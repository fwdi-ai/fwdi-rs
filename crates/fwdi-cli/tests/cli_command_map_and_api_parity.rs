use std::process::Command;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

fn fwdi_bin() -> &'static str {
    env!("CARGO_BIN_EXE_fwdi")
}

async fn spawn_echo_server() -> (
    String,
    std::sync::Arc<std::sync::Mutex<Vec<(String, String, String)>>>,
) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let log = std::sync::Arc::new(std::sync::Mutex::new(Vec::<(String, String, String)>::new()));
    let log_bg = log.clone();

    tokio::spawn(async move {
        while let Ok((mut socket, _)) = listener.accept().await {
            let mut buf = vec![0u8; 65536];
            let n = socket.read(&mut buf).await.unwrap_or(0);
            if n == 0 {
                continue;
            }
            let raw = String::from_utf8_lossy(&buf[..n]).to_string();
            let first_line = raw.lines().next().unwrap_or("");
            let mut parts = first_line.split_whitespace();
            let method = parts.next().unwrap_or("").to_string();
            let path = parts.next().unwrap_or("").to_string();
            let auth = raw
                .lines()
                .find_map(|l| {
                    let (k, v) = l.split_once(':')?;
                    if k.eq_ignore_ascii_case("authorization") {
                        Some(v.trim().to_string())
                    } else {
                        None
                    }
                })
                .unwrap_or_default();
            log_bg
                .lock()
                .unwrap()
                .push((method.clone(), path.clone(), auth));

            let body = serde_json::json!({
                "ok": true,
                "method": method,
                "path": path,
            })
            .to_string();
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            let _ = socket.write_all(resp.as_bytes()).await;
            let _ = socket.shutdown().await;
        }
    });

    (format!("http://{addr}"), log)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn fwdi_api_catalog_validation_host_guard_and_mapped_commands_work_end_to_end() {
    let (grid_url, grid_log) = spawn_echo_server().await;
    let (api_url, api_log) = spawn_echo_server().await;

    // 1. Version embeds contract version, SHA-256, and >= 596 canonical operations
    let out = Command::new(fwdi_bin()).arg("version").output().unwrap();
    assert_eq!(out.status.code(), Some(0));
    let ver: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert!(ver["operationCount"].as_u64().unwrap() >= 596);
    assert_eq!(ver["contractSha256"].as_str().unwrap().len(), 64);

    // 2. `fwdi api --list` & `--describe` (including Mode 1B windows & kill-switch)
    let out = Command::new(fwdi_bin())
        .args(["api", "--list", "--area", "reservations"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));
    let list_doc: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert!(list_doc["count"].as_u64().unwrap() >= 3);

    let out = Command::new(fwdi_bin())
        .args(["api", "--describe", "listClusterAddons"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));
    let desc_doc: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(desc_doc["method"], "GET");
    assert_eq!(desc_doc["path"], "/v1/clusters/{cluster_id}/addons");

    let out = Command::new(fwdi_bin())
        .args(["api", "--describe", "createElasticYieldScheduledWindow"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));
    let win_desc: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(win_desc["method"], "POST");
    assert_eq!(
        win_desc["path"],
        "/v1/exchange/elastic-yield/clusters/{cluster_id}/windows"
    );

    let out = Command::new(fwdi_bin())
        .args(["api", "--describe", "triggerElasticYieldClusterKillSwitch"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));
    let ks_desc: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(ks_desc["method"], "POST");
    assert_eq!(
        ks_desc["path"],
        "/v1/exchange/elastic-yield/clusters/{cluster_id}/kill-switch"
    );

    // 3. Missing required path parameter fails closed with usage exit code 2
    let out = Command::new(fwdi_bin())
        .env("FWDI_API_KEY", "fwk_test")
        .args(["--grid-url", &grid_url, "api", "listClusterAddons"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&out.stderr).contains("cluster_id"));

    // 4. Untrusted host is rejected before any credential leaves the machine
    let out = Command::new(fwdi_bin())
        .env("FWDI_API_KEY", "fwk_secret_never_send")
        .args([
            "--grid-url",
            "https://evil-fwdi.example.com",
            "api",
            "listClusterAddons",
            "--param",
            "cluster_id=clu_1",
        ])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&out.stderr).contains("untrusted non-Forward host"));

    // 5. `fwdi api <operationId>` dispatches accurately
    let out = Command::new(fwdi_bin())
        .env("FWDI_API_KEY", "fwk_inf_key")
        .env("FWDI_GRID_TOKEN", "human_grid_tok")
        .args([
            "--base-url",
            &api_url,
            "--grid-url",
            &grid_url,
            "api",
            "listClusterAddons",
            "--param",
            "cluster_id=clu_99",
        ])
        .output()
        .unwrap();
    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let res: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(res["path"], "/v1/clusters/clu_99/addons");

    // 6. Dual-credential routing: inference uses FWDI_API_KEY while grid uses FWDI_GRID_TOKEN
    let out = Command::new(fwdi_bin())
        .env("FWDI_API_KEY", "fwk_inf_key")
        .env("FWDI_GRID_TOKEN", "human_grid_tok")
        .args([
            "--base-url",
            &api_url,
            "--grid-url",
            &grid_url,
            "models",
            "list",
        ])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));
    assert_eq!(api_log.lock().unwrap()[0].2, "Bearer fwk_inf_key");
    assert_eq!(grid_log.lock().unwrap()[0].2, "Bearer human_grid_tok");

    // 7. Mapped commands (`audit sinks list`, `apps channels delete`, `compute pods availability`, `clusters exec-credential`)
    let out = Command::new(fwdi_bin())
        .env("FWDI_API_KEY", "fwk_test")
        .args(["--grid-url", &grid_url, "audit", "sinks", "list"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&out.stdout).unwrap()["path"],
        "/v1/audit/sinks"
    );

    // Destructive mapped command refuses without --yes, succeeds with --yes
    let out_blocked = Command::new(fwdi_bin())
        .env("FWDI_API_KEY", "fwk_test")
        .args([
            "--grid-url",
            &grid_url,
            "apps",
            "channels",
            "delete",
            "demo",
            "slack",
        ])
        .output()
        .unwrap();
    assert_eq!(out_blocked.status.code(), Some(2));

    let out_ok = Command::new(fwdi_bin())
        .env("FWDI_API_KEY", "fwk_test")
        .args([
            "--grid-url",
            &grid_url,
            "apps",
            "channels",
            "delete",
            "demo",
            "slack",
            "--yes",
        ])
        .output()
        .unwrap();
    assert_eq!(out_ok.status.code(), Some(0));
    let del_doc: serde_json::Value = serde_json::from_slice(&out_ok.stdout).unwrap();
    assert_eq!(del_doc["method"], "DELETE");
    assert_eq!(del_doc["path"], "/v1/agents/apps/demo/channels/slack");

    // Native Kubernetes exec-credential (zero Python dependency for kubectl)
    let out_ec = Command::new(fwdi_bin())
        .env("FWDI_API_KEY", "fwk_k8s_tok")
        .args(["clusters", "exec-credential"])
        .output()
        .unwrap();
    assert_eq!(out_ec.status.code(), Some(0));
    let ec: serde_json::Value = serde_json::from_slice(&out_ec.stdout).unwrap();
    assert_eq!(ec["apiVersion"], "client.authentication.k8s.io/v1beta1");
    assert_eq!(ec["kind"], "ExecCredential");
    assert_eq!(ec["status"]["token"], "fwk_k8s_tok");
}
