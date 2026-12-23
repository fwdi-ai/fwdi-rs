use fwdi_client::{
    AuthMode, ClientError, ForwardClient, ForwardClientConfig, RequestOptions, redact_secrets,
};
use reqwest::Method;
use serde::Deserialize;
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

#[derive(Deserialize)]
struct ConformanceSuite {
    vectors: Vec<ConformanceVector>,
}

#[derive(Deserialize)]
struct ConformanceVector {
    id: String,
    category: String,
    request: Option<VectorRequest>,
    #[serde(default)]
    responses: Vec<VectorResponse>,
    #[serde(default)]
    inputs: Vec<String>,
    expected: serde_json::Value,
}

#[derive(Deserialize)]
struct VectorRequest {
    method: String,
    path: String,
    #[serde(default)]
    idempotent: bool,
    body: Option<serde_json::Value>,
    #[serde(default)]
    headers: BTreeMap<String, String>,
    #[serde(default)]
    query: BTreeMap<String, u32>,
}

#[derive(Clone, Deserialize)]
struct VectorResponse {
    status: u16,
    #[serde(default)]
    headers: BTreeMap<String, String>,
    body: serde_json::Value,
}

struct CapturedRequest {
    headers: BTreeMap<String, String>,
}

async fn spawn_mock_server(
    responses: Vec<VectorResponse>,
) -> (String, Arc<Mutex<Vec<CapturedRequest>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let captured = Arc::new(Mutex::new(Vec::<CapturedRequest>::new()));
    let captured_bg = captured.clone();

    tokio::spawn(async move {
        let mut idx = 0usize;
        while let Ok((mut socket, _)) = listener.accept().await {
            let mut buf = vec![0u8; 65536];
            let n = socket.read(&mut buf).await.unwrap_or(0);
            if n == 0 {
                continue;
            }
            let raw = String::from_utf8_lossy(&buf[..n]).to_string();
            let mut hdrs = BTreeMap::new();
            let (head, _) = raw.split_once("\r\n\r\n").unwrap_or((&raw, ""));
            for line in head.lines().skip(1) {
                if let Some((k, v)) = line.split_once(':') {
                    hdrs.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
                }
            }
            captured_bg
                .lock()
                .unwrap()
                .push(CapturedRequest { headers: hdrs });

            let spec = responses[idx.min(responses.len() - 1)].clone();
            idx += 1;
            let body_json = serde_json::to_string(&spec.body).unwrap();
            let mut resp_str = format!(
                "HTTP/1.1 {} OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n",
                spec.status,
                body_json.len()
            );
            for (k, v) in &spec.headers {
                resp_str.push_str(&format!("{k}: {v}\r\n"));
            }
            resp_str.push_str("\r\n");
            resp_str.push_str(&body_json);
            let _ = socket.write_all(resp_str.as_bytes()).await;
            let _ = socket.shutdown().await;
        }
    });

    (format!("http://{addr}"), captured)
}

#[tokio::test]
async fn shared_phase_b_conformance_suite_passes_all_vectors() {
    let raw = include_str!("../fixtures/conformance_v1_suite.json");
    let suite: ConformanceSuite = serde_json::from_str(raw).unwrap();
    assert!(suite.vectors.len() >= 12);

    for vec in suite.vectors {
        if vec.category == "security" {
            let forbidden: Vec<&str> = vec.expected["mustNotContainSubstrings"]
                .as_array()
                .unwrap()
                .iter()
                .map(|v| v.as_str().unwrap())
                .collect();
            for input in &vec.inputs {
                let redacted = redact_secrets(input);
                for sub in &forbidden {
                    assert!(
                        !redacted.contains(sub),
                        "vector {} leaked {sub} in {redacted}",
                        vec.id
                    );
                }
            }
            continue;
        }

        let req_spec = vec.request.unwrap();
        let (base_url, captured) = spawn_mock_server(vec.responses).await;
        let sleeps = Arc::new(Mutex::new(Vec::<f64>::new()));
        let sleeps_hook = sleeps.clone();

        let client = ForwardClient::new(ForwardClientConfig {
            api_base_url: base_url.clone(),
            grid_base_url: base_url.clone(),
            auth_url: base_url,
            skip_real_sleep: true,
            sleep_hook: Some(Arc::new(move |d| {
                sleeps_hook.lock().unwrap().push(d.as_secs_f64());
            })),
            ..Default::default()
        })
        .unwrap();

        if vec.category == "pagination" {
            let limit = *req_spec.query.get("limit").unwrap_or(&2);
            let (items, pages) = client
                .paginate_deployments(None, &BTreeMap::new(), limit)
                .await
                .unwrap();
            let got: Vec<String> = items.into_iter().map(|d| d.id).collect();
            let exp: Vec<String> = vec.expected["collectedIds"]
                .as_array()
                .unwrap()
                .iter()
                .map(|v| v.as_str().unwrap().to_string())
                .collect();
            assert_eq!(got, exp, "vector {}", vec.id);
            assert_eq!(
                pages,
                vec.expected["pagesFetched"].as_u64().unwrap() as usize
            );
            continue;
        }

        if vec.category == "lifecycle" {
            let dep_id = req_spec.path.trim_start_matches("/v1/deployments/");
            let (dep, polls) = client
                .wait_for_deployment(dep_id, &["running", "failed", "deleted"], 10)
                .await
                .unwrap();
            assert_eq!(dep.status, vec.expected["terminalStatus"].as_str().unwrap());
            assert_eq!(polls, vec.expected["polls"].as_u64().unwrap() as usize);
            continue;
        }

        let method = Method::from_bytes(req_spec.method.as_bytes()).unwrap();
        let opts = RequestOptions {
            idempotent: req_spec.idempotent,
            headers: req_spec.headers,
            ..Default::default()
        };

        if vec
            .expected
            .get("succeeded")
            .and_then(|v| v.as_bool())
            .unwrap_or(false)
            || vec
                .expected
                .get("parsedWithoutError")
                .and_then(|v| v.as_bool())
                .unwrap_or(false)
        {
            let (data, _): (serde_json::Value, _) = client
                .grid_request(method, &req_spec.path, &[], req_spec.body.as_ref(), &opts)
                .await
                .unwrap_or_else(|e| panic!("vector {} failed unexpectedly: {e}", vec.id));

            if let Some(exp_attempts) = vec.expected.get("attempts").and_then(|v| v.as_u64()) {
                assert_eq!(
                    captured.lock().unwrap().len(),
                    exp_attempts as usize,
                    "{}",
                    vec.id
                );
            }
            if vec
                .expected
                .get("identicalIdempotencyKeyAcrossAttempts")
                .and_then(|v| v.as_bool())
                .unwrap_or(false)
            {
                let reqs = captured.lock().unwrap();
                let keys: Vec<_> = reqs
                    .iter()
                    .map(|r| {
                        r.headers
                            .get("idempotency-key")
                            .cloned()
                            .unwrap_or_default()
                    })
                    .collect();
                assert!(!keys[0].is_empty());
                assert!(keys.iter().all(|k| k == &keys[0]), "{}", vec.id);
            }
            if let Some(min_ra) = vec
                .expected
                .get("honoredRetryAfterMinSeconds")
                .and_then(|v| v.as_f64())
            {
                assert!(sleeps.lock().unwrap()[0] >= min_ra, "{}", vec.id);
            }
            if let Some(id) = vec.expected.get("resultId").and_then(|v| v.as_str()) {
                assert_eq!(data["id"].as_str().unwrap(), id, "{}", vec.id);
            }
            if let Some(st) = vec.expected.get("resultStatus").and_then(|v| v.as_str()) {
                assert_eq!(data["status"].as_str().unwrap(), st, "{}", vec.id);
            }
            continue;
        }

        let err = client
            .grid_request::<serde_json::Value>(
                method,
                &req_spec.path,
                &[],
                req_spec.body.as_ref(),
                &opts,
            )
            .await
            .expect_err(&format!("vector {} expected error", vec.id));

        match err {
            ClientError::Api(api) => {
                assert_eq!(
                    api.code,
                    vec.expected["errorCode"].as_str().unwrap(),
                    "{}",
                    vec.id
                );
                assert_eq!(
                    api.cli_exit_code().as_i32(),
                    vec.expected["cliExitCode"].as_i64().unwrap() as i32,
                    "{}",
                    vec.id
                );
                assert_eq!(
                    api.retryable,
                    vec.expected["retryable"].as_bool().unwrap(),
                    "{}",
                    vec.id
                );
                assert_eq!(
                    captured.lock().unwrap().len(),
                    vec.expected["attempts"].as_u64().unwrap() as usize,
                    "{}",
                    vec.id
                );
                if let Some(ms) = vec.expected.get("missingScope").and_then(|v| v.as_str()) {
                    assert_eq!(api.missing_scope.as_deref(), Some(ms), "{}", vec.id);
                }
                if let Some(rid) = vec.expected.get("requestId").and_then(|v| v.as_str()) {
                    assert_eq!(api.request_id.as_deref(), Some(rid), "{}", vec.id);
                }
            }
            other => panic!("vector {} got non-API error: {other:?}", vec.id),
        }
    }
}

#[tokio::test]
async fn service_account_mints_distinct_tokens_per_audience() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let seen_tokens = Arc::new(Mutex::new(Vec::<String>::new()));
    let seen_bg = seen_tokens.clone();

    tokio::spawn(async move {
        while let Ok((mut socket, _)) = listener.accept().await {
            let mut buf = vec![0u8; 65536];
            let n = socket.read(&mut buf).await.unwrap_or(0);
            if n == 0 {
                continue;
            }
            let raw = String::from_utf8_lossy(&buf[..n]).to_string();
            let (head, body) = raw.split_once("\r\n\r\n").unwrap_or((&raw, ""));
            let first_line = head.lines().next().unwrap_or("");
            let resp_body = if first_line.contains("/v1/oauth/token") {
                let parsed: serde_json::Value = serde_json::from_str(body).unwrap();
                let res = parsed["resource"].as_str().unwrap().to_string();
                serde_json::json!({
                    "access_token": format!("jwt_for_{res}"),
                    "token_type": "Bearer",
                    "expires_in": 900
                })
            } else {
                for line in head.lines().skip(1) {
                    if let Some((k, v)) = line.split_once(':') {
                        if k.trim().eq_ignore_ascii_case("authorization") {
                            seen_bg.lock().unwrap().push(v.trim().to_string());
                        }
                    }
                }
                serde_json::json!({"deployments": [], "data": []})
            };
            let json = serde_json::to_string(&resp_body).unwrap();
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                json.len(),
                json
            );
            let _ = socket.write_all(resp.as_bytes()).await;
            let _ = socket.shutdown().await;
        }
    });

    let url = format!("http://{addr}");
    let client = ForwardClient::new(ForwardClientConfig {
        api_base_url: url.clone(),
        grid_base_url: url.clone(),
        auth_url: url,
        api_audience: Some("https://api.fwdi.ai".to_string()),
        grid_audience: Some("https://bff.fwdi.ai".to_string()),
        auth: AuthMode::ClientCredentials {
            client_id: "svc_01rust".to_string(),
            client_secret: "fwsa_rust_secret_0123456789".to_string(),
            auth_url: format!("http://{addr}"),
            scopes: vec!["deployments:read".to_string(), "models:read".to_string()],
        },
        ..Default::default()
    })
    .unwrap();

    client
        .list_deployments(None, &BTreeMap::new(), None, None)
        .await
        .unwrap();
    client.list_models().await.unwrap();

    let auths = seen_tokens.lock().unwrap();
    assert_eq!(auths[0], "Bearer jwt_for_https://bff.fwdi.ai");
    assert_eq!(auths[1], "Bearer jwt_for_https://api.fwdi.ai");
}

#[test]
fn deployment_page_requires_an_explicit_list() {
    use fwdi_client::DeploymentListResponse;

    for invalid in [r#"{}"#, r#"{"items":[]}"#, r#"{"deployments":null}"#] {
        assert!(serde_json::from_str::<DeploymentListResponse>(invalid).is_err());
    }
    let empty: DeploymentListResponse = serde_json::from_str(r#"{"deployments":[]}"#).unwrap();
    assert!(empty.deployments.is_empty());
}
