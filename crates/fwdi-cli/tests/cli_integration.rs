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
