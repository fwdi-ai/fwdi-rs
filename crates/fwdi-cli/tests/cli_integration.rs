use std::process::Command;

fn fwdi_bin() -> &'static str {
    env!("CARGO_BIN_EXE_fwdi")
}

#[test]
fn binary_supports_output_formats_context_switching_and_doctor_offline() {
    let dir = std::env::temp_dir().join(format!(
        "fwdi-bin-integ-{}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let cfg_path = dir.join("config.json");

    // 1. version in json, table, yaml
    let v_json = Command::new(fwdi_bin())
        .env("FWDI_CONFIG_PATH", &cfg_path)
        .args(["version"])
        .output()
        .unwrap();
    assert!(v_json.status.success());
    let parsed: serde_json::Value = serde_json::from_slice(&v_json.stdout).unwrap();
    assert_eq!(parsed["version"], env!("CARGO_PKG_VERSION"));

    let v_yaml = Command::new(fwdi_bin())
        .env("FWDI_CONFIG_PATH", &cfg_path)
        .args(["--output", "yaml", "version"])
        .output()
        .unwrap();
    assert!(v_yaml.status.success());
    let yaml_text = String::from_utf8(v_yaml.stdout).unwrap();
    assert!(yaml_text.contains("runtime: rust"));

    let v_table = Command::new(fwdi_bin())
        .env("FWDI_CONFIG_PATH", &cfg_path)
        .args(["--output", "table", "version"])
        .output()
        .unwrap();
    assert!(v_table.status.success());
    let table_text = String::from_utf8(v_table.stdout).unwrap();
    assert!(table_text.contains("KEY"));
    assert!(table_text.contains(env!("CARGO_PKG_VERSION")));

    // 2. auth login on two profiles + context list/current/use
    let login_default = Command::new(fwdi_bin())
        .env("FWDI_CONFIG_PATH", &cfg_path)
        .env_remove("FWDI_API_KEY")
        .env_remove("FWDI_CLIENT_ID")
        .args([
            "auth",
            "login",
            "--key",
            "fwk_live_default_secret_1234567890",
        ])
        .output()
        .unwrap();
    assert!(login_default.status.success());
    let login_stdout = String::from_utf8(login_default.stdout).unwrap();
    assert!(!login_stdout.contains("default_secret_123456"));

    let login_staging = Command::new(fwdi_bin())
        .env("FWDI_CONFIG_PATH", &cfg_path)
        .env_remove("FWDI_API_KEY")
        .env_remove("FWDI_CLIENT_ID")
        .args([
            "--profile",
            "staging",
            "--base-url",
            "https://api.test.fwdi.ai",
            "auth",
            "login",
            "--key",
            "fwk_test_staging_secret_9876543210",
        ])
        .output()
        .unwrap();
    assert!(login_staging.status.success());

    let ctx_list = Command::new(fwdi_bin())
        .env("FWDI_CONFIG_PATH", &cfg_path)
        .args(["--output", "table", "context", "list"])
        .output()
        .unwrap();
    assert!(ctx_list.status.success());
    let ctx_table = String::from_utf8(ctx_list.stdout).unwrap();
    assert!(ctx_table.contains("default"));
    assert!(ctx_table.contains("staging"));

    let ctx_use = Command::new(fwdi_bin())
        .env("FWDI_CONFIG_PATH", &cfg_path)
        .args(["context", "use", "default"])
        .output()
        .unwrap();
    assert!(ctx_use.status.success());

    let ctx_cur = Command::new(fwdi_bin())
        .env("FWDI_CONFIG_PATH", &cfg_path)
        .args(["context", "current"])
        .output()
        .unwrap();
    assert!(ctx_cur.status.success());
    let cur_json: serde_json::Value = serde_json::from_slice(&ctx_cur.stdout).unwrap();
    assert_eq!(cur_json["profile"], "default");

    let ctx_bad = Command::new(fwdi_bin())
        .env("FWDI_CONFIG_PATH", &cfg_path)
        .args(["context", "use", "missing_profile"])
        .output()
        .unwrap();
    assert_eq!(ctx_bad.status.code(), Some(2));

    // 3. doctor --offline
    let doc = Command::new(fwdi_bin())
        .env("FWDI_CONFIG_PATH", &cfg_path)
        .args(["doctor", "--offline"])
        .output()
        .unwrap();
    assert!(doc.status.success());
    let doc_json: serde_json::Value = serde_json::from_slice(&doc.stdout).unwrap();
    assert_eq!(doc_json["status"], "ok");
    assert_eq!(doc_json["offline"], true);

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn binary_streams_chat_completions_tokens_to_stdout() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        if let Ok((mut socket, _)) = listener.accept().await {
            let mut buf = [0u8; 4096];
            let _ = socket.read(&mut buf).await;
            let sse = concat!(
                "data: {\"id\":\"1\",\"choices\":[{\"index\":0,\"delta\":{\"content\":\"Streamed \"}}]}\n\n",
                "data: {\"id\":\"1\",\"choices\":[{\"index\":0,\"delta\":{\"content\":\"OK\"}}]}\n\n",
                "data: [DONE]\n\n"
            );
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                sse.len(),
                sse
            );
            let _ = socket.write_all(resp.as_bytes()).await;
            let _ = socket.shutdown().await;
        }
    });

    let dir = std::env::temp_dir().join(format!(
        "fwdi-bin-stream-{}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let cfg_path = dir.join("config.json");
    let url = format!("http://{addr}");

    let out = tokio::task::spawn_blocking(move || {
        Command::new(fwdi_bin())
            .env("FWDI_CONFIG_PATH", &cfg_path)
            .env("FWDI_API_KEY", "fwk_stream_test_1234567890")
            .args([
                "--base-url",
                &url,
                "inference",
                "chat",
                "--model",
                "open/qwen3.8-flash",
                "--prompt",
                "hi",
                "--stream",
            ])
            .output()
            .unwrap()
    })
    .await
    .unwrap();

    assert!(out.status.success());
    assert_eq!(String::from_utf8(out.stdout).unwrap(), "Streamed OK\n");
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn binary_scheduler_quote_and_compute_availability_enforce_decision_2a_zone_flags() {
    use std::sync::{Arc, Mutex};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let captured: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let captured_srv = captured.clone();

    tokio::spawn(async move {
        for _ in 0..2 {
            if let Ok((mut socket, _)) = listener.accept().await {
                let mut buf = [0u8; 8192];
                let n = socket.read(&mut buf).await.unwrap_or(0);
                let req_str = String::from_utf8_lossy(&buf[..n]).to_string();
                let is_quote = req_str.starts_with("POST /v1/scheduler/quote");
                captured_srv.lock().unwrap().push(req_str);
                let body = if is_quote {
                    r#"{"placed":true,"placement_zone":"eu","applied_objective":"fastest_start","schedulerCapabilitySummary":{"effectiveScope":"eu","appliedObjective":"fastest_start","availabilityState":"available"}}"#
                } else {
                    r#"{"sku_id":"h100","placement_zone":"global","reserves_hardware":false,"available":true}"#
                };
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = socket.write_all(resp.as_bytes()).await;
                let _ = socket.shutdown().await;
            }
        }
    });

    let dir = std::env::temp_dir().join(format!(
        "fwdi-bin-omni-{}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let cfg_path = dir.join("config.json");
    let url = format!("http://{addr}");

    let cfg1 = cfg_path.clone();
    let url1 = url.clone();
    let quote_out = tokio::task::spawn_blocking(move || {
        Command::new(fwdi_bin())
            .env("FWDI_CONFIG_PATH", &cfg1)
            .env("FWDI_API_KEY", "fwk_omni_test_1234567890")
            .args([
                "--grid-url",
                &url1,
                "scheduler",
                "quote",
                "--sku",
                "h100",
                "--zone",
                "eu",
                "--region",
                "europe-west4",
                "--cloud",
                "gcp",
                "--objective",
                "fastest_start",
                "--max-rtt-ms",
                "25",
            ])
            .output()
            .unwrap()
    })
    .await
    .unwrap();
    assert!(
        quote_out.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&quote_out.stderr)
    );
    let q_json: serde_json::Value = serde_json::from_slice(&quote_out.stdout).unwrap();
    assert_eq!(q_json["placed"], true);
    assert_eq!(q_json["placement_zone"], "eu");

    let cfg2 = cfg_path.clone();
    let url2 = url.clone();
    let avail_out = tokio::task::spawn_blocking(move || {
        Command::new(fwdi_bin())
            .env("FWDI_CONFIG_PATH", &cfg2)
            .env("FWDI_API_KEY", "fwk_omni_test_1234567890")
            .args([
                "--grid-url",
                &url2,
                "compute",
                "availability",
                "--sku",
                "h100",
            ])
            .output()
            .unwrap()
    })
    .await
    .unwrap();
    assert!(
        avail_out.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&avail_out.stderr)
    );
    let a_json: serde_json::Value = serde_json::from_slice(&avail_out.stdout).unwrap();
    assert_eq!(a_json["reserves_hardware"], false);
    assert_eq!(a_json["placement_zone"], "global");

    let reqs = captured.lock().unwrap();
    assert_eq!(reqs.len(), 2);
    assert!(reqs[0].contains("POST /v1/scheduler/quote"));
    assert!(reqs[0].contains("\"zone\":\"eu\""));
    assert!(reqs[0].contains("\"regions\":[\"europe-west4\"]"));
    assert!(reqs[0].contains("\"objective\":\"fastest_start\""));
    assert!(reqs[0].contains("\"max_attempts\":8"));
    assert!(reqs[1].contains("GET /v1/compute/availability?"));
    assert!(reqs[1].contains("placement_zone=global"));
    assert!(reqs[1].contains("objective=lowest_cost_to_finish"));

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn binary_pods_and_sandbox_parity_commands_enforce_wire_contracts_and_fail_closed_cidrs() {
    use std::sync::{Arc, Mutex};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let captured: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let captured_srv = captured.clone();

    tokio::spawn(async move {
        while let Ok((mut socket, _)) = listener.accept().await {
            let mut buf = [0u8; 16384];
            let n = socket.read(&mut buf).await.unwrap_or(0);
            if n == 0 {
                continue;
            }
            let req_str = String::from_utf8_lossy(&buf[..n]).to_string();
            let first = req_str.lines().next().unwrap_or("");
            captured_srv.lock().unwrap().push(req_str.clone());
            let body = if first.contains("/ssh-token") {
                r#"{"podId":"pod_1","sshHost":"ssh.us-central1.fwdi.ai","sshPort":22001,"username":"root","certificate":"ssh-ed25519-cert-v01@openssh.com mock","expiresAt":"2026-12-29T12:00:00Z","allowedCidrs":["203.0.113.7/32"]}"#
            } else if first.contains("/logs") {
                r#"{"podId":"pod_1","container":"workload","logs":"ready\n","tailLines":50,"truncated":false,"fetchedAt":"2026-12-29T11:55:00Z"}"#
            } else {
                r#"{"ok":true,"status":"ok"}"#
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

    let dir = std::env::temp_dir().join(format!(
        "fwdi-bin-pods-sbx-{}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let cfg_path = dir.join("config.json");
    let url = format!("http://{addr}");

    let run_cli = |args: Vec<String>| {
        let cfg = cfg_path.clone();
        let grid_url = url.clone();
        tokio::task::spawn_blocking(move || {
            let mut full = vec!["--grid-url".to_string(), grid_url];
            full.extend(args);
            Command::new(fwdi_bin())
                .env("FWDI_CONFIG_PATH", &cfg)
                .env("FWDI_API_KEY", "fwk_pods_test_1234567890")
                .args(&full)
                .output()
                .unwrap()
        })
    };

    // Fail-closed local checks must exit with usage code 2 and send ZERO HTTP requests.
    let bad_ssh = run_cli(
        ["pods", "create", "--image", "alpine:3.20", "--ssh"]
            .into_iter()
            .map(String::from)
            .collect(),
    )
    .await
    .unwrap();
    assert_eq!(bad_ssh.status.code(), Some(2));

    let bad_tcp = run_cli(
        [
            "pods",
            "tunnels",
            "create",
            "pod_1",
            "--port",
            "5432",
            "--protocol",
            "tcp",
        ]
        .into_iter()
        .map(String::from)
        .collect(),
    )
    .await
    .unwrap();
    assert_eq!(bad_tcp.status.code(), Some(2));
    assert_eq!(captured.lock().unwrap().len(), 0);

    // Valid commands across `fwdi pods`, `fwdi compute pods`, and `fwdi sandbox`.
    let cmds: Vec<Vec<&str>> = vec![
        vec![
            "compute",
            "pods",
            "availability",
            "--kind",
            "gpu",
            "--capacity",
            "spot",
            "--sku",
            "l4",
            "--available-only",
        ],
        vec![
            "pods",
            "create",
            "--image",
            "pytorch/pytorch:2.4",
            "--sku",
            "l4",
            "--ssh",
            "--ssh-allow-cidr",
            "203.0.113.7/32",
            "--port",
            "8000:http:org",
        ],
        vec!["pods", "list", "--status", "running", "--limit", "5"],
        vec![
            "pods",
            "exec",
            "pod_1",
            "--workdir",
            "/app",
            "--timeout",
            "45",
            "--",
            "echo",
            "hello",
        ],
        vec![
            "pods",
            "logs",
            "pod_1",
            "--tail-lines",
            "50",
            "--since-seconds",
            "120",
            "--timestamps",
        ],
        vec![
            "pods",
            "ssh",
            "pod_1",
            "--allow-cidr",
            "203.0.113.7/32",
            "--ttl",
            "300",
            "--print-command",
        ],
        vec!["pods", "tunnels", "list", "pod_1"],
        vec![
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
        vec!["sandbox", "pause", "sbx_1"],
        vec!["sandbox", "resume", "sbx_1"],
        vec!["sandbox", "checkpoint", "sbx_1"],
        vec![
            "sandbox",
            "ssh",
            "sbx_1",
            "--allow-cidr",
            "203.0.113.7/32",
            "--print-command",
        ],
        vec![
            "sandbox",
            "upgrade-openshell",
            "sbx_1",
            "--tier",
            "dedicated_openshell_c4a",
        ],
        vec!["sandbox", "network", "list"],
        vec![
            "sandbox",
            "network",
            "create",
            "--name",
            "mesh",
            "--rule",
            "web:db:5432:tcp",
        ],
    ];

    for (idx, argv) in cmds.iter().enumerate() {
        let out = run_cli(argv.iter().map(|s| (*s).to_string()).collect())
            .await
            .unwrap();
        assert!(
            out.status.success(),
            "cmd #{idx} {argv:?} failed: stderr={}",
            String::from_utf8_lossy(&out.stderr)
        );
        if argv.contains(&"--print-command") {
            let parsed: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
            assert_eq!(
                parsed["sshCommand"],
                "ssh -p 22001 root@ssh.us-central1.fwdi.ai"
            );
        }
    }

    let reqs = captured.lock().unwrap();
    assert_eq!(reqs.len(), cmds.len());
    assert!(reqs[0].contains(
        "GET /v1/compute/availability?computeKind=gpu&capacityType=spot&sku=l4&availableOnly=true"
    ));
    assert!(reqs[1].contains("POST /v1/compute/pods"));
    assert!(reqs[1].contains("\"interruptionPolicy\":\"terminate\""));
    assert!(reqs[1].contains("\"sshAllowedCidrs\":[\"203.0.113.7/32\"]"));
    assert!(reqs[2].contains("GET /v1/compute/pods?status=running&limit=5"));
    assert!(reqs[3].contains("POST /v1/compute/pods/pod_1/exec"));
    assert!(reqs[3].contains("\"command\":[\"echo\",\"hello\"]"));
    assert!(reqs[3].contains("\"workdir\":\"/app\""));
    assert!(reqs[3].contains("\"timeoutSeconds\":45"));
    assert!(
        reqs[4].contains(
            "GET /v1/compute/pods/pod_1/logs?tailLines=50&sinceSeconds=120&timestamps=true"
        )
    );
    assert!(reqs[5].contains("POST /v1/compute/pods/pod_1/ssh-token"));
    assert!(reqs[6].contains("GET /v1/compute/pods/pod_1/tunnels"));
    assert!(reqs[7].contains("POST /v1/compute/pods/pod_1/tunnels"));
    assert!(reqs[8].contains("POST /v1/sandboxes/sbx_1/pause"));
    assert!(reqs[9].contains("POST /v1/sandboxes/sbx_1/resume"));
    assert!(reqs[10].contains("POST /v1/sandboxes/sbx_1/checkpoint"));
    assert!(reqs[11].contains("POST /v1/sandboxes/sbx_1/ssh-token"));
    assert!(reqs[12].contains("POST /v1/sandboxes/sbx_1/upgrade-openshell"));
    assert!(reqs[12].contains("\"targetTier\":\"dedicated_openshell_c4a\""));
    assert!(reqs[13].contains("GET /v1/sandboxes/networks"));
    assert!(reqs[14].contains("POST /v1/sandboxes/networks"));
    assert!(reqs[14].contains("\"sourceTag\":\"web\""));

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn binary_rfc8628_device_login_and_switch_org_refresh_work_end_to_end() {
    use std::io::{Read as _, Write as _};
    let dir = std::env::temp_dir().join(format!("fwdi-rfc8628-test-{}", std::process::id()));
    let _ = std::fs::create_dir_all(&dir);
    let cfg_path = dir.join("config.json");

    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let base_url = format!("http://{addr}");
    let poll_count = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let poll_count_srv = std::sync::Arc::clone(&poll_count);
    let base_srv = base_url.clone();

    std::thread::spawn(move || {
        for _ in 0..8 {
            let Ok((mut stream, _)) = listener.accept() else {
                break;
            };
            let _ = stream.set_read_timeout(Some(std::time::Duration::from_secs(5)));
            let mut buf = [0u8; 8192];
            let n = stream.read(&mut buf).unwrap_or(0);
            let req = String::from_utf8_lossy(&buf[..n]).to_string();
            let first_line = req.lines().next().unwrap_or("");
            let (status, body) = if first_line.starts_with("GET /.well-known/openid-configuration")
            {
                (
                    "200 OK",
                    serde_json::json!({
                        "issuer": base_srv,
                        "device_authorization_endpoint": format!("{base_srv}/v1/auth/oauth/device"),
                        "token_endpoint": format!("{base_srv}/v1/auth/token"),
                        "grant_types_supported": [
                            "authorization_code",
                            "refresh_token",
                            "urn:ietf:params:oauth:grant-type:device_code"
                        ]
                    })
                    .to_string(),
                )
            } else if first_line.starts_with("POST /v1/auth/oauth/device") {
                (
                    "200 OK",
                    serde_json::json!({
                        "device_code": "fwdi_dev_mock_code_1234567890",
                        "user_code": "BCDF-GHJK",
                        "verification_uri": format!("{base_srv}/oauth/device"),
                        "verification_uri_complete": format!("{base_srv}/oauth/device?user_code=BCDF-GHJK"),
                        "expires_in": 600,
                        "interval": 1
                    })
                    .to_string(),
                )
            } else if first_line.starts_with("POST /v1/auth/token")
                && req.contains("grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Adevice_code")
            {
                let attempt = poll_count_srv.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                if attempt == 0 {
                    (
                        "400 Bad Request",
                        serde_json::json!({"error": "authorization_pending"}).to_string(),
                    )
                } else {
                    (
                        "200 OK",
                        serde_json::json!({
                            "access_token": "eyJhbGciOiJSUzI1NiJ9.device_org_alpha.sig",
                            "token_type": "Bearer",
                            "expires_in": 900,
                            "refresh_token": "rt_device_alpha_001",
                            "scope": "openid email deployments:read"
                        })
                        .to_string(),
                    )
                }
            } else if first_line.starts_with("POST /v1/auth/token")
                && req.contains("grant_type=refresh_token")
                && req.contains("organization_id=org_fwdi_beta")
            {
                (
                    "200 OK",
                    serde_json::json!({
                        "access_token": "eyJhbGciOiJSUzI1NiJ9.switched_org_beta.sig",
                        "token_type": "Bearer",
                        "expires_in": 900,
                        "refresh_token": "rt_device_beta_002",
                        "scope": "openid email deployments:read"
                    })
                    .to_string(),
                )
            } else {
                (
                    "404 Not Found",
                    serde_json::json!({"error": "not_found"}).to_string(),
                )
            };
            let resp = format!(
                "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = stream.write_all(resp.as_bytes());
        }
    });

    // 1. Run `fwdi auth login --device` end-to-end against RFC 8628 server
    let login_out = Command::new(env!("CARGO_BIN_EXE_fwdi"))
        .env("FWDI_CONFIG_PATH", &cfg_path)
        .args([
            "--auth-url",
            &base_url,
            "--grid-url",
            "https://bff.test.fwdi.ai",
            "auth",
            "login",
            "--device",
            "--timeout",
            "15",
            "--output",
            "json",
        ])
        .output()
        .unwrap();
    assert!(
        login_out.status.success(),
        "device login failed: stderr={}",
        String::from_utf8_lossy(&login_out.stderr)
    );
    let login_stderr = String::from_utf8_lossy(&login_out.stderr);
    assert!(login_stderr.contains("BCDF-GHJK"));
    let login_json: serde_json::Value = serde_json::from_slice(&login_out.stdout).unwrap();
    assert_eq!(login_json["authMethod"], "oauth_device_code");

    // 2. Run `fwdi auth switch-org org_fwdi_beta` — rotates refresh token without re-login!
    let switch_out = Command::new(env!("CARGO_BIN_EXE_fwdi"))
        .env("FWDI_CONFIG_PATH", &cfg_path)
        .args([
            "--auth-url",
            &base_url,
            "auth",
            "switch-org",
            "org_fwdi_beta",
            "--output",
            "json",
        ])
        .output()
        .unwrap();
    assert!(
        switch_out.status.success(),
        "switch-org failed: stderr={}",
        String::from_utf8_lossy(&switch_out.stderr)
    );
    let switch_json: serde_json::Value = serde_json::from_slice(&switch_out.stdout).unwrap();
    assert_eq!(switch_json["status"], "switched");
    assert_eq!(switch_json["orgId"], "org_fwdi_beta");
    assert_eq!(switch_json["tokenRotated"], true);

    let saved_cfg: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&cfg_path).unwrap()).unwrap();
    assert_eq!(
        saved_cfg["profiles"]["default"]["access_token"],
        "eyJhbGciOiJSUzI1NiJ9.switched_org_beta.sig"
    );
    assert_eq!(
        saved_cfg["profiles"]["default"]["refresh_token"],
        "rt_device_beta_002"
    );
    assert_eq!(saved_cfg["profiles"]["default"]["org_id"], "org_fwdi_beta");

    let _ = std::fs::remove_dir_all(&dir);
}

#[cfg(unix)]
#[test]
fn binary_local_delegate_honors_fwdi_python_and_emits_single_json_document() {
    use std::os::unix::fs::PermissionsExt;

    let dir = std::env::temp_dir().join(format!("fwdi-local-delegate-test-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();

    let args_log = dir.join("args.txt");
    let fake_python = dir.join("fake-python");
    std::fs::write(
        &fake_python,
        format!(
            "#!/bin/sh\nprintf '%s\\n' \"$*\" > '{}'\nprintf '{{\"decision\":\"allow\",\"allowed\":true}}\\n'\nexit 0\n",
            args_log.display()
        ),
    )
    .unwrap();
    let mut perms = std::fs::metadata(&fake_python).unwrap().permissions();
    perms.set_mode(0o755);
    std::fs::set_permissions(&fake_python, perms).unwrap();

    let out = Command::new(env!("CARGO_BIN_EXE_fwdi"))
        .env("PATH", "/usr/bin:/bin")
        .env("FWDI_PYTHON", &fake_python)
        .args(["local", "guardrails", "test", "--text", "Verify clause 1.1"])
        .output()
        .unwrap();

    assert!(
        out.status.success(),
        "fwdi local failed: stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    // Output must be a single valid JSON document (no trailing second JSON object appended by Rust).
    let parsed: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap_or_else(|e| {
        panic!(
            "Expected single JSON document, got parse error {e}; stdout={}",
            String::from_utf8_lossy(&out.stdout)
        )
    });
    assert_eq!(parsed["decision"], "allow");
    assert_eq!(parsed["allowed"], true);

    let captured = std::fs::read_to_string(&args_log).unwrap();
    assert!(
        captured.starts_with("-m fwdi.local_cli local guardrails test --text Verify clause 1.1"),
        "unexpected delegated args: {captured}"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn binary_sends_grant_envelope_header_only_to_grid_host() {
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::sync::{Arc, Mutex};

    let grid_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let grid_addr = grid_listener.local_addr().unwrap();
    let grid_hdr = Arc::new(Mutex::new(String::new()));
    let grid_hdr_clone = Arc::clone(&grid_hdr);
    let grid_thread = std::thread::spawn(move || {
        if let Ok((mut stream, _)) = grid_listener.accept() {
            let mut buf = [0u8; 4096];
            let n = stream.read(&mut buf).unwrap_or(0);
            *grid_hdr_clone.lock().unwrap() = String::from_utf8_lossy(&buf[..n]).to_lowercase();
            let body = r#"{"allocations":[]}"#;
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            let _ = stream.write_all(resp.as_bytes());
        }
    });

    let api_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let api_addr = api_listener.local_addr().unwrap();
    let api_hdr = Arc::new(Mutex::new(String::new()));
    let api_hdr_clone = Arc::clone(&api_hdr);
    let api_thread = std::thread::spawn(move || {
        if let Ok((mut stream, _)) = api_listener.accept() {
            let mut buf = [0u8; 4096];
            let n = stream.read(&mut buf).unwrap_or(0);
            *api_hdr_clone.lock().unwrap() = String::from_utf8_lossy(&buf[..n]).to_lowercase();
            let body = r#"{"data":[]}"#;
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            let _ = stream.write_all(resp.as_bytes());
        }
    });

    let out_grid = Command::new(env!("CARGO_BIN_EXE_fwdi"))
        .env("FWDI_GRID_URL", format!("http://{grid_addr}"))
        .env("FWDI_BASE_URL", format!("http://{api_addr}"))
        .env("FWDI_GRID_TOKEN", "test_tok")
        .env("FWDI_ORG_ID", "org_test")
        .args([
            "--grant-envelope",
            "eyJlbnZlbG9wZV9pZCI6ImVudl8xIn0",
            "reseller",
            "allocations-list",
        ])
        .output()
        .unwrap();
    assert!(
        out_grid.status.success(),
        "grid call failed: {}",
        String::from_utf8_lossy(&out_grid.stderr)
    );
    grid_thread.join().unwrap();
    assert!(
        grid_hdr.lock().unwrap().contains(
            "x-fwdi-grant-envelope: eyjlbnzlbG9wzv9pzci6imvudl8xin0"
                .to_lowercase()
                .as_str()
        ),
        "missing x-fwdi-grant-envelope on grid request: {}",
        grid_hdr.lock().unwrap()
    );

    let out_api = Command::new(env!("CARGO_BIN_EXE_fwdi"))
        .env("FWDI_GRID_URL", format!("http://{grid_addr}"))
        .env("FWDI_BASE_URL", format!("http://{api_addr}"))
        .env("FWDI_API_KEY", "fwk_test_key")
        .args([
            "--grant-envelope",
            "eyJlbnZlbG9wZV9pZCI6ImVudl8xIn0",
            "models",
            "list",
        ])
        .output()
        .unwrap();
    assert!(
        out_api.status.success(),
        "api call failed: {}",
        String::from_utf8_lossy(&out_api.stderr)
    );
    api_thread.join().unwrap();
    assert!(
        !api_hdr.lock().unwrap().contains("x-fwdi-grant-envelope"),
        "x-fwdi-grant-envelope leaked to inference api host!"
    );
}

#[test]
fn model_factory_cli_eval_score_and_train_deploy_wire_full_contracts() {
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::sync::{Arc, Mutex};

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let captured: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let cap_clone = Arc::clone(&captured);

    let srv = std::thread::spawn(move || {
        for _ in 0..3 {
            let (mut stream, _) = listener.accept().unwrap();
            let mut raw = Vec::new();
            let mut buf = [0u8; 4096];
            loop {
                let n = stream.read(&mut buf).unwrap();
                if n == 0 {
                    break;
                }
                raw.extend_from_slice(&buf[..n]);
                if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                    let hdrs = String::from_utf8_lossy(&raw[..pos]).to_lowercase();
                    let content_len: usize = hdrs
                        .lines()
                        .find_map(|l| l.strip_prefix("content-length:"))
                        .and_then(|v| v.trim().parse().ok())
                        .unwrap_or(0);
                    if raw.len() >= pos + 4 + content_len {
                        break;
                    }
                }
            }
            cap_clone
                .lock()
                .unwrap()
                .push(String::from_utf8_lossy(&raw).to_string());
            let body = r#"{"ok":true,"score":0.9987,"outputTokens":0,"modelRevision":"fwdi-nemotron-3.5-decision-8b@cc5928c3db5f"}"#;
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            stream.write_all(resp.as_bytes()).unwrap();
        }
    });

    // 1. Decision model choice scoring via `evals` alias + idempotency key
    let out_score = Command::new(env!("CARGO_BIN_EXE_fwdi"))
        .env("FWDI_GRID_URL", format!("http://{addr}"))
        .env("FWDI_API_KEY", "fwk_test_key")
        .args([
            "--idempotency-key",
            "idem-score-1",
            "evals",
            "score",
            "--prompt",
            "2+2?",
            "--candidate",
            "4",
            "--rubric",
            "Equal to 4",
            "--output-kind",
            "choice",
            "--choice",
            "fail",
            "--choice",
            "pass",
        ])
        .output()
        .unwrap();
    assert!(
        out_score.status.success(),
        "evals score failed: {}",
        String::from_utf8_lossy(&out_score.stderr)
    );

    // 2. 1-click dedicated checkpoint deploy with --gpu-type
    let out_deploy = Command::new(env!("CARGO_BIN_EXE_fwdi"))
        .env("FWDI_GRID_URL", format!("http://{addr}"))
        .env("FWDI_API_KEY", "fwk_test_key")
        .args([
            "train",
            "deploy",
            "job_123",
            "--step",
            "200",
            "--mode",
            "dedicated",
            "--gpu-type",
            "a100_80gb",
            "--adapter-name",
            "legal-v2",
        ])
        .output()
        .unwrap();
    assert!(
        out_deploy.status.success(),
        "train deploy failed: {}",
        String::from_utf8_lossy(&out_deploy.stderr)
    );

    // 3. train submit with repeatable --volume mount
    let out_submit = Command::new(env!("CARGO_BIN_EXE_fwdi"))
        .env("FWDI_GRID_URL", format!("http://{addr}"))
        .env("FWDI_API_KEY", "fwk_test_key")
        .args([
            "train",
            "submit",
            "--spec",
            r#"{"kind":"sft","baseModel":"Qwen/Qwen2.5-7B-Instruct"}"#,
            "--volume",
            "vol_abc:/data:ro",
        ])
        .output()
        .unwrap();
    assert!(
        out_submit.status.success(),
        "train submit --volume failed: {}",
        String::from_utf8_lossy(&out_submit.stderr)
    );

    srv.join().unwrap();
    let reqs = captured.lock().unwrap();
    assert_eq!(reqs.len(), 3);
    assert!(reqs[0].contains("POST /v1/evaluations "));
    assert!(
        reqs[0]
            .to_lowercase()
            .contains("idempotency-key: idem-score-1")
    );
    assert!(reqs[0].contains(r#""outputKind":"choice""#));
    assert!(reqs[0].contains(r#""choices":["fail","pass"]"#));

    assert!(
        reqs[1].contains("POST /v1/training/jobs/job_123:deploy "),
        "req1={}",
        reqs[1]
    );
    assert!(reqs[1].contains(r#""step":200"#), "req1={}", reqs[1]);
    assert!(
        reqs[1].contains(r#""mode":"dedicated""#),
        "req1={}",
        reqs[1]
    );
    assert!(
        reqs[1].contains(r#""gpuType":"a100_80gb""#),
        "req1={}",
        reqs[1]
    );

    assert!(
        reqs[2].contains("POST /v1/training/jobs "),
        "req2={}",
        reqs[2]
    );
    assert!(reqs[2].contains(r#""volumeMounts""#), "req2={}", reqs[2]);
    assert!(reqs[2].contains("vol_abc"), "req2={}", reqs[2]);
}

#[test]
fn binary_yield_windows_and_kill_switch_enforce_wire_contracts() {
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::sync::{Arc, Mutex};

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let captured: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let cap_bg = Arc::clone(&captured);

    let srv = std::thread::spawn(move || {
        // Expect 8 HTTP requests:
        // 1. windows list (json)
        // 2. windows list (table)
        // 3. windows create (inline --spec + idempotency key)
        // 4. windows create (@file --spec)
        // 5. windows cancel
        // 6. kill-switch (no body + idempotency key)
        // 7. kill-switch (--reason)
        // 8. kill-switch (--spec @file + --reason override)
        // 9. kill-switch HTTP 422 error path
        for idx in 0..9 {
            let (mut sock, _) = listener.accept().unwrap();
            let mut raw = Vec::new();
            let mut buf = [0u8; 8192];
            let header_end;
            loop {
                let n = sock.read(&mut buf).unwrap_or(0);
                if n == 0 {
                    break;
                }
                raw.extend_from_slice(&buf[..n]);
                if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                    header_end = pos + 4;
                    let head = String::from_utf8_lossy(&raw[..pos]);
                    let content_len = head
                        .lines()
                        .find_map(|l| {
                            let (k, v) = l.split_once(':')?;
                            if k.eq_ignore_ascii_case("content-length") {
                                v.trim().parse::<usize>().ok()
                            } else {
                                None
                            }
                        })
                        .unwrap_or(0);
                    while raw.len() < header_end + content_len {
                        let m = sock.read(&mut buf).unwrap_or(0);
                        if m == 0 {
                            break;
                        }
                        raw.extend_from_slice(&buf[..m]);
                    }
                    break;
                }
            }
            let req_text = String::from_utf8_lossy(&raw).to_string();
            cap_bg.lock().unwrap().push(req_text);

            let (status, reason, body) = match idx {
                0 | 1 => (
                    200,
                    "OK",
                    r#"{"windows":[{"windowId":"win_01","clusterId":"clu_p0a_01","status":"scheduled","gpuCount":8,"skuId":"b200"}]}"#,
                ),
                2 | 3 => (
                    200,
                    "OK",
                    r#"{"windowId":"win_02","clusterId":"clu_p0a_01","status":"scheduled","gpuCount":8,"skuId":"b200"}"#,
                ),
                4 => (
                    200,
                    "OK",
                    r#"{"windowId":"win_02","clusterId":"clu_p0a_01","status":"cancelled"}"#,
                ),
                5..=7 => (
                    200,
                    "OK",
                    r#"{"clusterId":"clu_p0a_01","tenantId":"org_owner_1","elasticYieldDisabled":true,"lendingLimitSetTo":0,"cancelledWindowIds":["win_01"],"killSwitchActivatedAt":"2026-12-31T18:10:00Z"}"#,
                ),
                _ => (
                    422,
                    "Unprocessable Entity",
                    r#"{"error":{"code":"VALIDATION_ERROR","message":"Sovereign cluster cannot enable Elastic Yield"}}"#,
                ),
            };
            let resp = format!(
                "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = sock.write_all(resp.as_bytes());
        }
    });

    let grid_url = format!("http://{addr}");
    let tmp_dir = std::env::temp_dir().join(format!("fwdi_yield_cli_test_{}", std::process::id()));
    std::fs::create_dir_all(&tmp_dir).unwrap();
    let win_spec_path = tmp_dir.join("window.json");
    std::fs::write(
        &win_spec_path,
        r#"{"startAt":"2027-01-02T00:00:00Z","endAt":"2027-01-02T08:00:00Z","gpuCount":16,"skuId":"b200"}"#,
    )
    .unwrap();
    let ks_spec_path = tmp_dir.join("kill_switch.json");
    std::fs::write(&ks_spec_path, r#"{"operator":"oncall","reason":"initial"}"#).unwrap();

    // 1. `fwdi yield windows list` (JSON output)
    let out_list = Command::new(env!("CARGO_BIN_EXE_fwdi"))
        .env("FWDI_GRID_URL", &grid_url)
        .env("FWDI_GRID_TOKEN", "grid_tok_yield")
        .env("FWDI_API_KEY", "fwk_inf_unused")
        .args(["yield", "windows", "list", "clu_p0a_01"])
        .output()
        .unwrap();
    assert_eq!(
        out_list.status.code(),
        Some(0),
        "stderr={}",
        String::from_utf8_lossy(&out_list.stderr)
    );
    let list_json: serde_json::Value = serde_json::from_slice(&out_list.stdout).unwrap();
    assert_eq!(list_json["windows"][0]["windowId"], "win_01");

    // 2. `fwdi yield windows list -o table`
    let out_table = Command::new(env!("CARGO_BIN_EXE_fwdi"))
        .env("FWDI_GRID_URL", &grid_url)
        .env("FWDI_API_KEY", "fwk_yield_key")
        .args([
            "--output",
            "table",
            "--fields",
            "windowId,status",
            "yield",
            "windows",
            "list",
            "clu_p0a_01",
        ])
        .output()
        .unwrap();
    assert_eq!(out_table.status.code(), Some(0));
    let table_txt = String::from_utf8_lossy(&out_table.stdout);
    assert!(table_txt.contains("win_01"), "table={table_txt}");
    assert!(table_txt.contains("scheduled"), "table={table_txt}");

    // 3. `fwdi yield windows create` with inline --spec & --idempotency-key
    let out_create_inline = Command::new(env!("CARGO_BIN_EXE_fwdi"))
        .env("FWDI_GRID_URL", &grid_url)
        .env("FWDI_API_KEY", "fwk_yield_key")
        .args([
            "--idempotency-key",
            "idem-win-cli-1",
            "yield",
            "windows",
            "create",
            "clu_p0a_01",
            "--spec",
            r#"{"startAt":"2026-12-31T22:00:00Z","endAt":"2027-01-01T06:00:00Z","gpuCount":8,"skuId":"b200"}"#,
        ])
        .output()
        .unwrap();
    assert_eq!(
        out_create_inline.status.code(),
        Some(0),
        "stderr={}",
        String::from_utf8_lossy(&out_create_inline.stderr)
    );
    let created_doc: serde_json::Value = serde_json::from_slice(&out_create_inline.stdout).unwrap();
    assert_eq!(created_doc["windowId"], "win_02");

    // 4. `fwdi yield windows create` with @file --spec
    let at_win_spec = format!("@{}", win_spec_path.display());
    let out_create_file = Command::new(env!("CARGO_BIN_EXE_fwdi"))
        .env("FWDI_GRID_URL", &grid_url)
        .env("FWDI_API_KEY", "fwk_yield_key")
        .args([
            "yield",
            "windows",
            "create",
            "clu_p0a_01",
            "--spec",
            &at_win_spec,
        ])
        .output()
        .unwrap();
    assert_eq!(
        out_create_file.status.code(),
        Some(0),
        "stderr={}",
        String::from_utf8_lossy(&out_create_file.stderr)
    );

    // 5. `fwdi yield windows cancel`
    let out_cancel = Command::new(env!("CARGO_BIN_EXE_fwdi"))
        .env("FWDI_GRID_URL", &grid_url)
        .env("FWDI_API_KEY", "fwk_yield_key")
        .args(["yield", "windows", "cancel", "clu_p0a_01", "win_02"])
        .output()
        .unwrap();
    assert_eq!(
        out_cancel.status.code(),
        Some(0),
        "stderr={}",
        String::from_utf8_lossy(&out_cancel.stderr)
    );
    let cancel_doc: serde_json::Value = serde_json::from_slice(&out_cancel.stdout).unwrap();
    assert_eq!(cancel_doc["status"], "cancelled");

    // 6. `fwdi yield kill-switch` (empty body + idempotency key)
    let out_ks_bare = Command::new(env!("CARGO_BIN_EXE_fwdi"))
        .env("FWDI_GRID_URL", &grid_url)
        .env("FWDI_GRID_TOKEN", "grid_tok_yield")
        .args([
            "--idempotency-key",
            "idem-ks-cli-1",
            "yield",
            "kill-switch",
            "clu_p0a_01",
        ])
        .output()
        .unwrap();
    assert_eq!(
        out_ks_bare.status.code(),
        Some(0),
        "stderr={}",
        String::from_utf8_lossy(&out_ks_bare.stderr)
    );
    let ks_doc: serde_json::Value = serde_json::from_slice(&out_ks_bare.stdout).unwrap();
    assert_eq!(ks_doc["elasticYieldDisabled"], true);

    // 7. `fwdi yield kill-switch --reason`
    let out_ks_reason = Command::new(env!("CARGO_BIN_EXE_fwdi"))
        .env("FWDI_GRID_URL", &grid_url)
        .env("FWDI_API_KEY", "fwk_yield_key")
        .args([
            "yield",
            "kill-switch",
            "clu_p0a_01",
            "--reason",
            "urgent owner training run",
        ])
        .output()
        .unwrap();
    assert_eq!(
        out_ks_reason.status.code(),
        Some(0),
        "stderr={}",
        String::from_utf8_lossy(&out_ks_reason.stderr)
    );

    // 8. `fwdi yield kill-switch --spec @file --reason override`
    let at_ks_spec = format!("@{}", ks_spec_path.display());
    let out_ks_merge = Command::new(env!("CARGO_BIN_EXE_fwdi"))
        .env("FWDI_GRID_URL", &grid_url)
        .env("FWDI_API_KEY", "fwk_yield_key")
        .args([
            "yield",
            "kill-switch",
            "clu_p0a_01",
            "--spec",
            &at_ks_spec,
            "--reason",
            "override reason",
        ])
        .output()
        .unwrap();
    assert_eq!(
        out_ks_merge.status.code(),
        Some(0),
        "stderr={}",
        String::from_utf8_lossy(&out_ks_merge.stderr)
    );

    // 9. Server error (HTTP 422) propagates non-zero exit code & structured error JSON on stderr
    let out_422 = Command::new(env!("CARGO_BIN_EXE_fwdi"))
        .env("FWDI_GRID_URL", &grid_url)
        .env("FWDI_API_KEY", "fwk_yield_key")
        .args(["yield", "kill-switch", "clu_p0b_sovereign"])
        .output()
        .unwrap();
    assert_ne!(out_422.status.code(), Some(0));
    let err_doc: serde_json::Value = serde_json::from_slice(&out_422.stderr).unwrap();
    assert_eq!(err_doc["errorDetail"]["httpStatus"], 422);

    // 10. Client-side fail-closed validation (no HTTP calls sent)
    let out_bad_spec = Command::new(env!("CARGO_BIN_EXE_fwdi"))
        .env("FWDI_GRID_URL", &grid_url)
        .env("FWDI_API_KEY", "fwk_yield_key")
        .args([
            "yield",
            "windows",
            "create",
            "clu_p0a_01",
            "--spec",
            "[1,2,3]",
        ])
        .output()
        .unwrap();
    assert_eq!(out_bad_spec.status.code(), Some(2));

    let out_empty_reason = Command::new(env!("CARGO_BIN_EXE_fwdi"))
        .env("FWDI_GRID_URL", &grid_url)
        .env("FWDI_API_KEY", "fwk_yield_key")
        .args(["yield", "kill-switch", "clu_p0a_01", "--reason", "   "])
        .output()
        .unwrap();
    assert_eq!(out_empty_reason.status.code(), Some(2));

    let out_traversal = Command::new(env!("CARGO_BIN_EXE_fwdi"))
        .env("FWDI_GRID_URL", &grid_url)
        .env("FWDI_API_KEY", "fwk_never_send")
        .args(["yield", "windows", "cancel", "clu_p0a_01", "../escape"])
        .output()
        .unwrap();
    assert_eq!(out_traversal.status.code(), Some(2));

    srv.join().unwrap();
    let _ = std::fs::remove_dir_all(&tmp_dir);

    let reqs = captured.lock().unwrap();
    assert_eq!(reqs.len(), 9);
    assert!(reqs[0].starts_with("GET /v1/exchange/elastic-yield/clusters/clu_p0a_01/windows "));
    assert!(
        reqs[0]
            .to_ascii_lowercase()
            .contains("authorization: bearer grid_tok_yield")
    );
    assert!(reqs[2].starts_with("POST /v1/exchange/elastic-yield/clusters/clu_p0a_01/windows "));
    assert!(
        reqs[2]
            .to_ascii_lowercase()
            .contains("idempotency-key: idem-win-cli-1")
    );
    assert!(reqs[2].contains(r#""gpuCount":8"#));
    assert!(reqs[3].starts_with("POST /v1/exchange/elastic-yield/clusters/clu_p0a_01/windows "));
    assert!(reqs[3].contains(r#""gpuCount":16"#));
    assert!(
        reqs[4]
            .starts_with("DELETE /v1/exchange/elastic-yield/clusters/clu_p0a_01/windows/win_02 ")
    );
    assert!(
        reqs[5].starts_with("POST /v1/exchange/elastic-yield/clusters/clu_p0a_01/kill-switch ")
    );
    assert!(
        reqs[5]
            .to_ascii_lowercase()
            .contains("idempotency-key: idem-ks-cli-1")
    );
    assert!(reqs[5].to_ascii_lowercase().contains("content-length: 0"));
    assert!(
        reqs[5]
            .to_ascii_lowercase()
            .contains("authorization: bearer grid_tok_yield")
    );
    assert!(
        reqs[6].starts_with("POST /v1/exchange/elastic-yield/clusters/clu_p0a_01/kill-switch ")
    );
    assert!(reqs[6].contains(r#""reason":"urgent owner training run""#));
    assert!(
        reqs[7].starts_with("POST /v1/exchange/elastic-yield/clusters/clu_p0a_01/kill-switch ")
    );
    assert!(reqs[7].contains(r#""operator":"oncall""#));
    assert!(reqs[7].contains(r#""reason":"override reason""#));
    assert!(
        reqs[8]
            .starts_with("POST /v1/exchange/elastic-yield/clusters/clu_p0b_sovereign/kill-switch ")
    );
}
