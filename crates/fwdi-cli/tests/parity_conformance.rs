//! Command-by-command CLI contract parity, client identity `User-Agent` (`ENG-10324`),
//! two-axis residency (`ENG-11160`), pure-JSON stdout, and canonical failure exit-code
//! conformance suite (`ENG-10321`).

use std::io::{Read, Write};
use std::net::TcpListener;
use std::process::Command;
use std::sync::{Arc, Mutex};
use std::thread;

fn spawn_mock_http(
    status: u16,
    reason: &'static str,
    extra_headers: Vec<(&'static str, &'static str)>,
    body: &'static str,
) -> (String, Arc<Mutex<Vec<String>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
    let addr = listener.local_addr().expect("local addr");
    let captured = Arc::new(Mutex::new(Vec::new()));
    let cap_clone = Arc::clone(&captured);

    thread::spawn(move || {
        for stream in listener.incoming().take(3) {
            let Ok(mut sock) = stream else { break };
            let mut buf = [0u8; 8192];
            let n = sock.read(&mut buf).unwrap_or(0);
            let req_text = String::from_utf8_lossy(&buf[..n]).to_string();
            cap_clone.lock().unwrap().push(req_text);
            let mut resp = format!(
                "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n",
                body.len()
            );
            for (k, v) in &extra_headers {
                resp.push_str(&format!("{k}: {v}\r\n"));
            }
            resp.push_str("\r\n");
            resp.push_str(body);
            let _ = sock.write_all(resp.as_bytes());
        }
    });

    (format!("http://127.0.0.1:{}", addr.port()), captured)
}

fn fwdi_bin() -> &'static str {
    env!("CARGO_BIN_EXE_fwdi")
}

#[test]
fn cli_sends_fwdi_cli_user_agent_target_region_and_emits_pure_ansi_free_json() {
    let (base_url, captured) = spawn_mock_http(
        200,
        "OK",
        vec![
            ("X-Fwdi-Execution-Region", "us-central1"),
            ("X-Fwdi-Residency-Mode", "flexible"),
        ],
        r#"{"object":"list","data":[{"id":"nemotron-3.5-lightning","owned_by":"fwdi"}]}"#,
    );

    let out = Command::new(fwdi_bin())
        .args([
            "--base-url",
            &base_url,
            "--grid-url",
            &base_url,
            "--target-region",
            "us-central1",
            "--max-retries",
            "1",
            "--output",
            "json",
            "models",
            "list",
        ])
        .env("FWDI_API_KEY", "fwk_test_parity_token_123456")
        .env_remove("FWDI_REGION")
        .env_remove("FWDI_PROFILE")
        .output()
        .expect("run fwdi models list");

    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        !stdout.contains('\x1b'),
        "JSON stdout must never contain ANSI codes"
    );
    let parsed: serde_json::Value =
        serde_json::from_str(&stdout).expect("stdout must be valid JSON");
    assert_eq!(parsed["data"][0]["id"], "nemotron-3.5-lightning");

    let reqs = captured.lock().unwrap();
    assert!(!reqs.is_empty(), "mock server must receive request");
    let first_req = reqs[0].to_ascii_lowercase();
    assert!(
        first_req.contains(&format!(
            "user-agent: fwdi-cli/{}",
            env!("CARGO_PKG_VERSION")
        )),
        "CLI must identify itself as fwdi-cli/<ver> (ENG-10324), got:\n{}",
        reqs[0]
    );
    assert!(
        first_req.contains("x-fwdi-target-region: us-central1"),
        "CLI must forward X-Fwdi-Target-Region (ENG-11160), got:\n{}",
        reqs[0]
    );
}

#[test]
fn cli_maps_all_canonical_http_and_residency_errors_to_stable_exit_codes() {
    let cases: &[(u16, &'static str, &'static str, i32, &'static str)] = &[
        (
            401,
            "Unauthorized",
            r#"{"code":"AUTH_REQUIRED","message":"bad token"}"#,
            3,
            "AUTH_REQUIRED",
        ),
        (
            403,
            "Forbidden",
            r#"{"code":"INSUFFICIENT_ROLE","message":"denied"}"#,
            4,
            "INSUFFICIENT_ROLE",
        ),
        (
            404,
            "Not Found",
            r#"{"code":"NOT_FOUND","message":"missing"}"#,
            5,
            "NOT_FOUND",
        ),
        (
            421,
            "Misdirected Request",
            r#"{"code":"RESIDENCY_MISDIRECTED","message":"EU-strict org cannot execute in us-central1"}"#,
            4,
            "RESIDENCY_MISDIRECTED",
        ),
        (
            429,
            "Too Many Requests",
            r#"{"code":"RATE_LIMITED","message":"slow down"}"#,
            7,
            "RATE_LIMITED",
        ),
        (
            503,
            "Service Unavailable",
            r#"{"code":"SERVICE_UNAVAILABLE","message":"down"}"#,
            8,
            "SERVICE_UNAVAILABLE",
        ),
    ];

    for (status, reason, body, expected_code, expected_err_code) in cases {
        let (base_url, _) = spawn_mock_http(*status, reason, vec![], body);
        let out = Command::new(fwdi_bin())
            .args([
                "--base-url",
                &base_url,
                "--grid-url",
                &base_url,
                "--max-retries",
                "1",
                "--output",
                "json",
                "models",
                "list",
            ])
            .env("FWDI_API_KEY", "fwk_test_parity_token_123456")
            .env_remove("FWDI_REGION")
            .output()
            .expect("run fwdi error case");

        assert_eq!(
            out.status.code(),
            Some(*expected_code),
            "HTTP {status} must map to exit code {expected_code}, stderr={}",
            String::from_utf8_lossy(&out.stderr)
        );
        let combined = format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(
            combined.contains(expected_err_code),
            "HTTP {status} output missing {expected_err_code}: {combined}"
        );
        if *status == 421 {
            assert!(
                combined.to_ascii_lowercase().contains("home region")
                    || combined.to_ascii_lowercase().contains("residency"),
                "HTTP 421 must include clear strict-residency remediation copy: {combined}"
            );
        }
    }
}

#[test]
fn cli_maps_connection_refused_to_transient_exit_code_8() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind ephemeral");
    let unused_port = listener.local_addr().unwrap().port();
    drop(listener);
    let dead_url = format!("http://127.0.0.1:{unused_port}");

    let out = Command::new(fwdi_bin())
        .args([
            "--base-url",
            &dead_url,
            "--grid-url",
            &dead_url,
            "--max-retries",
            "1",
            "--request-timeout",
            "2",
            "--output",
            "json",
            "models",
            "list",
        ])
        .env("FWDI_API_KEY", "fwk_test_parity_token_123456")
        .env_remove("FWDI_REGION")
        .output()
        .expect("run fwdi dead port");

    assert_eq!(
        out.status.code(),
        Some(8),
        "connection refused must map to CliExitCode::Transient (8)"
    );
}

#[test]
fn sdk_client_defaults_to_fwdi_sdk_rust_user_agent() {
    let cfg = fwdi_client::ForwardClientConfig::default();
    assert_eq!(cfg.client_surface, fwdi_client::ClientSurface::Sdk);
    assert_eq!(
        cfg.client_surface.user_agent(),
        concat!("fwdi-sdk-rust/", env!("CARGO_PKG_VERSION"))
    );
    assert_eq!(
        fwdi_client::ClientSurface::Cli.user_agent(),
        concat!("fwdi-cli/", env!("CARGO_PKG_VERSION"))
    );
}
