use std::collections::HashSet;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

fn fwdi_bin() -> &'static str {
    env!("CARGO_BIN_EXE_fwdi")
}

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("crates dir")
        .parent()
        .expect("repo root")
        .to_path_buf()
}

fn unique_temp_dir(prefix: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "{prefix}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn real_cli_routes_all_19_read_only_live_test_commands_via_get() {
    let seen: Arc<Mutex<Vec<(String, String)>>> = Arc::new(Mutex::new(Vec::new()));
    let seen_srv = Arc::clone(&seen);
    let stop = Arc::new(AtomicBool::new(false));
    let stop_srv = Arc::clone(&stop);

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let addr = listener.local_addr().unwrap();
    let base_url = format!("http://{addr}");

    let server = std::thread::spawn(move || {
        while !stop_srv.load(Ordering::Relaxed) {
            match listener.accept() {
                Ok((mut socket, _)) => {
                    let _ = socket.set_nonblocking(false);
                    let _ = socket.set_read_timeout(Some(Duration::from_secs(5)));
                    let mut buf = vec![0u8; 8192];
                    let n = socket.read(&mut buf).unwrap_or(0);
                    if n == 0 {
                        continue;
                    }
                    let raw = String::from_utf8_lossy(&buf[..n]);
                    let first = raw.lines().next().unwrap_or("");
                    let mut parts = first.split_whitespace();
                    let method = parts.next().unwrap_or("").to_string();
                    let target = parts.next().unwrap_or("").to_string();
                    seen_srv.lock().unwrap().push((method, target.clone()));

                    let (status, body) = match target.as_str() {
                        "/.well-known/openid-configuration" => {
                            ("200 OK", r#"{"issuer":"https://auth.test.fwdi.ai"}"#)
                        }
                        "/health" => ("200 OK", r#"{"status":"ok"}"#),
                        "/v1/status/public" => (
                            "200 OK",
                            r#"{"status":"operational","components":[{"id":"grid_api","status":"operational"}]}"#,
                        ),
                        "/v1/models" => ("200 OK", r#"{"object":"list","data":[{"id":"m1"}]}"#),
                        "/v1/deployments?limit=1" => ("200 OK", r#"{"deployments":[]}"#),
                        "/v1/clusters/on-demand/skus" => ("200 OK", r#"{"skus":[]}"#),
                        "/v1/catalog/clusters" => ("200 OK", r#"{"catalog":[],"regions":[]}"#),
                        "/v1/exchange/listings" => ("200 OK", r#"{"listings":[]}"#),
                        "/v1/sandboxes/capabilities" => (
                            "200 OK",
                            r#"{"runtimeEnabled":true,"diskSnapshotsEnabled":true}"#,
                        ),
                        "/v1/templates" => ("200 OK", r#"{"templates":[]}"#),
                        "/v1/clusters" => ("200 OK", r#"{"clusters":[]}"#),
                        "/v1/clusters/storage-availability" => {
                            ("200 OK", r#"{"regionalCells":[]}"#)
                        }
                        "/v1/volumes" => ("200 OK", r#"{"volumes":[]}"#),
                        "/v1/environments" => (
                            "200 OK",
                            r#"{"environments":[{"slug":"forward/enterprise-bench"}]}"#,
                        ),
                        "/v1/training/jobs" => ("200 OK", r#"{"jobs":[]}"#),
                        "/v1/training/artifacts" => ("200 OK", r#"{"artifacts":[]}"#),
                        "/v1/evaluations/hosted" => ("200 OK", r#"{"runs":[]}"#),
                        "/v1/traces?limit=1" => ("200 OK", r#"{"traces":[]}"#),
                        "/v1/agents/architect/workspace" => ("200 OK", r#"{"plans":[],"apps":[]}"#),
                        "/v1/agents/reimaginer/workspace" => ("200 OK", r#"{"engagements":[]}"#),
                        _ => (
                            "404 Not Found",
                            r#"{"code":"NOT_FOUND","message":"unknown"}"#,
                        ),
                    };

                    let resp = format!(
                        "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nX-Fwdi-Execution-Region: us-central1\r\nX-Fwdi-Residency-Mode: flexible\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = socket.write_all(resp.as_bytes());
                    let _ = socket.flush();
                }
                Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(5));
                }
                Err(_) => break,
            }
        }
    });

    let dir = unique_temp_dir("fwdi-live-test-real-cli");
    let cfg_path = dir.join("profile.json");

    let commands: &[(&[&str], &str)] = &[
        (&["doctor"], "status"),
        (&["status", "--public"], "components"),
        (&["models", "list"], "data"),
        (&["deployments", "list", "--limit", "1"], "deployments"),
        (&["compute", "skus"], "skus"),
        (&["clusters", "catalog"], "catalog"),
        (&["yield", "listings"], "listings"),
        (&["capabilities", "sandboxes"], "runtimeEnabled"),
        (&["templates", "list"], "templates"),
        (&["clusters", "list"], "clusters"),
        (&["clusters", "storage-availability"], "regionalCells"),
        (&["volumes", "list"], "volumes"),
        (&["env", "list"], "environments"),
        (&["train", "list"], "jobs"),
        (&["train", "artifacts", "list"], "artifacts"),
        (&["eval", "list"], "runs"),
        (&["traces", "list", "--limit", "1"], "traces"),
        (&["architect", "workspace"], "plans"),
        (&["reimaginer", "workspace"], "engagements"),
    ];

    for (argv, expected_key) in commands {
        let out = Command::new(fwdi_bin())
            .env("FWDI_CONFIG_PATH", &cfg_path)
            .env("FWDI_API_KEY", "fwk_test_live_parity_key")
            .env("FWDI_BASE_URL", &base_url)
            .env("FWDI_GRID_URL", &base_url)
            .env("FWDI_AUTH_URL", &base_url)
            .env("FWDI_TIMEOUT", "10")
            .env("FWDI_MAX_RETRIES", "1")
            .args(*argv)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "command {:?} failed: stderr={}",
            argv,
            String::from_utf8_lossy(&out.stderr)
        );
        let parsed: serde_json::Value = serde_json::from_slice(&out.stdout)
            .unwrap_or_else(|e| panic!("command {:?} produced invalid JSON: {e}", argv));
        assert!(
            parsed.get(*expected_key).is_some(),
            "command {:?} missing key '{}': {parsed}",
            argv,
            expected_key
        );
        if *argv == ["doctor"] {
            assert_eq!(parsed["status"], "ok", "doctor must report ok: {parsed}");
            let probes = parsed["probes"].as_array().expect("doctor probes array");
            assert_eq!(probes.len(), 3);
            assert!(probes.iter().all(|p| p["reachable"] == true));
        }
    }

    stop.store(true, Ordering::Relaxed);
    let _ = server.join();

    let recorded = seen.lock().unwrap().clone();
    assert!(
        recorded.iter().all(|(method, _)| method == "GET"),
        "all live-test commands must be strictly read-only GET requests: {recorded:?}"
    );
    let paths: HashSet<String> = recorded.into_iter().map(|(_, p)| p).collect();
    for required in [
        "/.well-known/openid-configuration",
        "/health",
        "/v1/status/public",
        "/v1/models",
        "/v1/deployments?limit=1",
        "/v1/clusters/on-demand/skus",
        "/v1/catalog/clusters",
        "/v1/exchange/listings",
        "/v1/sandboxes/capabilities",
        "/v1/templates",
        "/v1/clusters",
        "/v1/clusters/storage-availability",
        "/v1/volumes",
        "/v1/environments",
        "/v1/training/jobs",
        "/v1/training/artifacts",
        "/v1/evaluations/hosted",
        "/v1/traces?limit=1",
        "/v1/agents/architect/workspace",
        "/v1/agents/reimaginer/workspace",
    ] {
        assert!(
            paths.contains(required),
            "missing expected route '{required}' in {paths:?}"
        );
    }

    let _ = std::fs::remove_dir_all(&dir);
}

#[cfg(unix)]
#[test]
fn live_test_script_enforces_issuer_redaction_and_scope_gating() {
    use std::os::unix::fs::PermissionsExt;

    let script = repo_root().join("scripts/live-test.sh");
    let dir = unique_temp_dir("fwdi-live-test-script");
    let mock_cli = dir.join("mock-fwdi.sh");

    let mock_body = r#"#!/usr/bin/env bash
set -euo pipefail
test "${FWDI_BASE_URL:-}" = "https://api.test.fwdi.ai"
test "${FWDI_GRID_URL:-}" = "https://bff.test.fwdi.ai"
test "${FWDI_AUTH_URL:-}" = "https://auth.test.fwdi.ai"
test -z "${FWDI_API_KEY:-}"
test -z "${FWDI_CLIENT_SECRET:-}"
test -z "${FWDI_GRID_TOKEN:-}"
case "$*" in
  "auth login --oidc-provider github_actions")
    echo '{"status":"authenticated"}'
    ;;
  "doctor")
    echo '{"status":"ok","probes":[{"reachable":true},{"reachable":true},{"reachable":true}]}'
    ;;
  "status --public")
    echo '{"status":"operational","components":[{"id":"grid_api","status":"operational"}]}'
    ;;
  "models list")
    echo '{"data":[{"id":"secret-tenant-model-sentinel"}]}'
    ;;
  "deployments list --limit 1")
    echo '{"deployments":[{"id":"secret-tenant-deployment-sentinel"}]}'
    ;;
  "compute skus")
    echo '{"skus":[{"skuId":"h100"}]}'
    ;;
  "clusters catalog")
    echo '{"catalog":[],"regions":[]}'
    ;;
  "yield listings")
    echo '{"listings":[]}'
    ;;
  "capabilities sandboxes")
    echo '{"runtimeEnabled":true}'
    ;;
  "templates list")
    if [[ "${MOCK_SCOPE_GATED:-0}" == "1" ]]; then
      echo '{"errorDetail":{"code":"MISSING_SCOPE","httpStatus":403,"missingScope":"templates:read"}}' >&2
      exit 4
    fi
    echo '{"templates":[{"id":"secret-tenant-template-sentinel"}]}'
    ;;
  "clusters list")
    if [[ "${MOCK_SCOPE_GATED:-0}" == "1" ]]; then
      echo '{"errorDetail":{"code":"MISSING_SCOPE","httpStatus":403,"missingScope":"clusters:read"}}' >&2
      exit 4
    fi
    echo '{"clusters":[]}'
    ;;
  "clusters storage-availability")
    if [[ "${MOCK_SCOPE_GATED:-0}" == "1" ]]; then
      echo '{"errorDetail":{"code":"MISSING_SCOPE","httpStatus":403,"missingScope":"clusters:read"}}' >&2
      exit 4
    fi
    echo '{"regionalCells":[]}'
    ;;
  "volumes list")
    if [[ "${MOCK_SCOPE_GATED:-0}" == "1" ]]; then
      echo '{"errorDetail":{"code":"MISSING_SCOPE","httpStatus":403,"missingScope":"volumes:read"}}' >&2
      exit 4
    fi
    echo '{"volumes":[]}'
    ;;
  "env list")
    if [[ "${MOCK_SCOPE_GATED:-0}" == "1" ]]; then
      echo '{"errorDetail":{"code":"MISSING_SCOPE","httpStatus":403,"missingScope":"evaluations:read"}}' >&2
      exit 4
    fi
    echo '{"environments":[]}'
    ;;
  "train list")
    if [[ "${MOCK_SCOPE_GATED:-0}" == "1" ]]; then
      echo '{"errorDetail":{"code":"MISSING_SCOPE","httpStatus":403,"missingScope":"training:read"}}' >&2
      exit 4
    fi
    echo '{"jobs":[]}'
    ;;
  "train artifacts list")
    if [[ "${MOCK_SCOPE_GATED:-0}" == "1" ]]; then
      echo '{"errorDetail":{"code":"MISSING_SCOPE","httpStatus":403,"missingScope":"training:read"}}' >&2
      exit 4
    fi
    echo '{"artifacts":[]}'
    ;;
  "eval list")
    if [[ "${MOCK_SCOPE_GATED:-0}" == "1" ]]; then
      echo '{"errorDetail":{"code":"MISSING_SCOPE","httpStatus":403,"missingScope":"evaluations:read"}}' >&2
      exit 4
    fi
    echo '{"runs":[]}'
    ;;
  "traces list --limit 1")
    if [[ "${MOCK_SCOPE_GATED:-0}" == "1" ]]; then
      echo '{"errorDetail":{"code":"MISSING_SCOPE","httpStatus":403,"missingScope":"traces:read"}}' >&2
      exit 4
    fi
    echo '{"traces":[{"prompt":"secret-tenant-trace-sentinel"}]}'
    ;;
  "architect workspace")
    if [[ "${MOCK_SCOPE_GATED:-0}" == "1" ]]; then
      echo '{"errorDetail":{"code":"MISSING_SCOPE","httpStatus":403,"missingScope":"agent:read"}}' >&2
      exit 4
    fi
    echo '{"plans":[]}'
    ;;
  "reimaginer workspace")
    if [[ "${MOCK_SCOPE_GATED:-0}" == "1" ]]; then
      echo '{"errorDetail":{"code":"MISSING_SCOPE","httpStatus":403,"missingScope":"agent:read"}}' >&2
      exit 4
    fi
    echo '{"engagements":[]}'
    ;;
  *)
    echo "unexpected command: $*" >&2
    exit 99
    ;;
esac
"#;
    std::fs::write(&mock_cli, mock_body).unwrap();
    let mut perms = std::fs::metadata(&mock_cli).unwrap().permissions();
    perms.set_mode(0o755);
    std::fs::set_permissions(&mock_cli, perms).unwrap();

    // 1. Full 19/19 pass with zero tenant data leaked and static creds stripped.
    let full = Command::new("bash")
        .arg(&script)
        .arg(&mock_cli)
        .env("FWDI_TEST_CLIENT_ID", "svc_test_example")
        .env("FWDI_TEST_AUTH_URL", "https://auth.test.fwdi.ai")
        .env("ACTIONS_ID_TOKEN_REQUEST_TOKEN", "oidc_tok")
        .env(
            "ACTIONS_ID_TOKEN_REQUEST_URL",
            "https://oidc.example.invalid",
        )
        .env("FWDI_API_KEY", "should-be-unset")
        .env("FWDI_CLIENT_SECRET", "should-be-unset")
        .output()
        .unwrap();
    let full_stdout = String::from_utf8_lossy(&full.stdout);
    let full_stderr = String::from_utf8_lossy(&full.stderr);
    assert!(
        full.status.success(),
        "full live-test.sh failed: stdout={full_stdout} stderr={full_stderr}"
    );
    assert!(full_stdout.contains("TEST live parity passed (19 passed, 0 scope-gated)."));
    for sentinel in [
        "secret-tenant-model-sentinel",
        "secret-tenant-deployment-sentinel",
        "secret-tenant-template-sentinel",
        "secret-tenant-trace-sentinel",
        "should-be-unset",
    ] {
        assert!(
            !full_stdout.contains(sentinel) && !full_stderr.contains(sentinel),
            "tenant or credential sentinel leaked: {sentinel}"
        );
    }

    // 2. Scope-gated mode (SA only has models:read + deployments:read) passes by default.
    let gated = Command::new("bash")
        .arg(&script)
        .arg(&mock_cli)
        .env("FWDI_TEST_CLIENT_ID", "svc_test_example")
        .env("ACTIONS_ID_TOKEN_REQUEST_TOKEN", "oidc_tok")
        .env(
            "ACTIONS_ID_TOKEN_REQUEST_URL",
            "https://oidc.example.invalid",
        )
        .env("MOCK_SCOPE_GATED", "1")
        .output()
        .unwrap();
    let gated_stdout = String::from_utf8_lossy(&gated.stdout);
    assert!(
        gated.status.success(),
        "scope-gated run should pass: stdout={gated_stdout} stderr={}",
        String::from_utf8_lossy(&gated.stderr)
    );
    assert!(gated_stdout.contains("TEST live parity passed (8 passed, 11 scope-gated)."));

    // 3. FWDI_TEST_REQUIRE_ALL_SCOPES=1 fails closed on 403 MISSING_SCOPE.
    let strict = Command::new("bash")
        .arg(&script)
        .arg(&mock_cli)
        .env("FWDI_TEST_CLIENT_ID", "svc_test_example")
        .env("ACTIONS_ID_TOKEN_REQUEST_TOKEN", "oidc_tok")
        .env(
            "ACTIONS_ID_TOKEN_REQUEST_URL",
            "https://oidc.example.invalid",
        )
        .env("MOCK_SCOPE_GATED", "1")
        .env("FWDI_TEST_REQUIRE_ALL_SCOPES", "1")
        .output()
        .unwrap();
    assert!(
        !strict.status.success(),
        "strict scope mode must fail on MISSING_SCOPE"
    );

    // 4. Rejects non-TEST auth issuer.
    let bad_issuer = Command::new("bash")
        .arg(&script)
        .arg(&mock_cli)
        .env("FWDI_TEST_CLIENT_ID", "svc_test_example")
        .env("FWDI_TEST_AUTH_URL", "https://auth.fwdi.ai")
        .env("ACTIONS_ID_TOKEN_REQUEST_TOKEN", "oidc_tok")
        .env(
            "ACTIONS_ID_TOKEN_REQUEST_URL",
            "https://oidc.example.invalid",
        )
        .output()
        .unwrap();
    assert!(
        !bad_issuer.status.success(),
        "production auth issuer must be rejected"
    );

    let _ = std::fs::remove_dir_all(&dir);
}
