use base64::Engine;
use fwdi_client::{
    AuthMode, CONTRACT_OPERATIONS, CONTRACT_VERSION, ClientError, ForwardClient,
    ForwardClientConfig, HostTarget, RequestOptions, is_allowed_forward_host, redact_secrets,
};
use reqwest::Method;
use serde::Deserialize;
use sha2::{Digest, Sha256};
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
    #[serde(default, rename = "sseChunks")]
    sse_chunks: Vec<String>,
    #[serde(default, rename = "binaryPayloadBase64")]
    binary_payload_base64: Option<String>,
    #[serde(default, rename = "contentType")]
    content_type: Option<String>,
    expected: serde_json::Value,
}

#[derive(Deserialize)]
struct VectorLifecycle {
    #[serde(default, rename = "terminalStates")]
    terminal_states: Vec<String>,
    #[serde(default, rename = "awaitingHumanStates")]
    awaiting_human_states: Vec<String>,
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
    #[serde(default)]
    lifecycle: Option<VectorLifecycle>,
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

async fn spawn_raw_server(content_type: String, payload: Vec<u8>) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        if let Ok((mut socket, _)) = listener.accept().await {
            let mut buf = vec![0u8; 65536];
            let _ = socket.read(&mut buf).await;
            let header = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                payload.len()
            );
            let _ = socket.write_all(header.as_bytes()).await;
            let _ = socket.write_all(&payload).await;
            let _ = socket.shutdown().await;
        }
    });
    format!("http://{addr}")
}

#[tokio::test]
async fn shared_phase_b_conformance_suite_passes_all_vectors() {
    let raw = include_str!("../fixtures/conformance_v1_suite.json");
    let suite: ConformanceSuite = serde_json::from_str(raw).unwrap();
    assert!(suite.vectors.len() >= 20);
    assert!(!CONTRACT_VERSION.is_empty());
    assert!(CONTRACT_OPERATIONS.len() >= 596);
    for (op_id, method, path) in [
        (
            "listElasticYieldScheduledWindows",
            "GET",
            "/v1/exchange/elastic-yield/clusters/{cluster_id}/windows",
        ),
        (
            "createElasticYieldScheduledWindow",
            "POST",
            "/v1/exchange/elastic-yield/clusters/{cluster_id}/windows",
        ),
        (
            "cancelElasticYieldScheduledWindow",
            "DELETE",
            "/v1/exchange/elastic-yield/clusters/{cluster_id}/windows/{window_id}",
        ),
        (
            "triggerElasticYieldClusterKillSwitch",
            "POST",
            "/v1/exchange/elastic-yield/clusters/{cluster_id}/kill-switch",
        ),
    ] {
        let meta = fwdi_client::find_contract_operation(op_id)
            .unwrap_or_else(|| panic!("missing contract operation {op_id}"));
        assert_eq!(meta.method, method, "method mismatch for {op_id}");
        assert_eq!(meta.path, path, "path mismatch for {op_id}");
        assert_eq!(meta.host, "bff.fwdi.ai", "host mismatch for {op_id}");
        assert_eq!(
            meta.host_target,
            HostTarget::Grid,
            "host_target mismatch for {op_id}"
        );
    }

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

        if vec.category == "streaming" {
            let payload = vec.sse_chunks.join("").into_bytes();
            let base_url = spawn_raw_server("text/event-stream".to_string(), payload).await;
            let client = ForwardClient::new(ForwardClientConfig {
                api_base_url: base_url.clone(),
                grid_base_url: base_url.clone(),
                auth_url: base_url,
                ..Default::default()
            })
            .unwrap();
            let req_body = vec.request.and_then(|r| r.body).unwrap_or_else(
                || serde_json::json!({"model": "open/qwen3.8-flash", "stream": true}),
            );
            let stream = client.chat_completions_stream(&req_body).await.unwrap();
            let chunks = stream.collect_chunks().await.unwrap();
            let text: String = chunks.iter().filter_map(|c| c.content_delta()).collect();
            assert_eq!(
                chunks.len(),
                vec.expected["chunkCount"].as_u64().unwrap() as usize
            );
            assert_eq!(text, vec.expected["concatenatedText"].as_str().unwrap());
            continue;
        }

        if vec.category == "download" {
            let raw_bytes = base64::engine::general_purpose::STANDARD
                .decode(vec.binary_payload_base64.as_deref().unwrap_or_default())
                .unwrap();
            let ct = vec
                .content_type
                .unwrap_or_else(|| "application/octet-stream".to_string());
            let base_url = spawn_raw_server(ct, raw_bytes).await;
            let client = ForwardClient::new(ForwardClientConfig {
                api_base_url: base_url.clone(),
                grid_base_url: base_url.clone(),
                auth_url: base_url,
                ..Default::default()
            })
            .unwrap();
            let path = vec.request.unwrap().path;
            let stream = client
                .download_stream(HostTarget::Api, &path, &[], &RequestOptions::default())
                .await
                .unwrap();
            let collected = stream.collect_bytes().await.unwrap();
            assert_eq!(
                collected.len(),
                vec.expected["byteLength"].as_u64().unwrap() as usize
            );
            let digest = format!("{:x}", Sha256::digest(&collected));
            assert_eq!(digest, vec.expected["sha256"].as_str().unwrap());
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
            let default_term = vec![
                "running".to_string(),
                "succeeded".to_string(),
                "completed".to_string(),
                "failed".to_string(),
                "cancelled".to_string(),
                "deleted".to_string(),
            ];
            let default_human = vec![
                "awaiting_approval".to_string(),
                "interrupted".to_string(),
                "waiting_for_approval".to_string(),
            ];
            let lc = req_spec.lifecycle.as_ref();
            let term_owned = lc
                .filter(|l| !l.terminal_states.is_empty())
                .map(|l| l.terminal_states.clone())
                .unwrap_or(default_term);
            let human_owned = lc
                .filter(|l| !l.awaiting_human_states.is_empty())
                .map(|l| l.awaiting_human_states.clone())
                .unwrap_or(default_human);
            let term_refs: Vec<&str> = term_owned.iter().map(String::as_str).collect();
            let human_refs: Vec<&str> = human_owned.iter().map(String::as_str).collect();

            let (doc, polls, awaiting_human) = client
                .wait_for_lifecycle(
                    HostTarget::Grid,
                    &req_spec.path,
                    &term_refs,
                    &human_refs,
                    10,
                )
                .await
                .unwrap();
            assert_eq!(
                doc["status"].as_str().unwrap(),
                vec.expected["terminalStatus"].as_str().unwrap()
            );
            assert_eq!(polls, vec.expected["polls"].as_u64().unwrap() as usize);
            if let Some(exp_ah) = vec.expected.get("awaitingHuman").and_then(|v| v.as_bool()) {
                assert_eq!(awaiting_human, exp_ah, "vector {}", vec.id);
            }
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
            if vec
                .expected
                .get("requiresContentLengthZero")
                .and_then(|v| v.as_bool())
                .unwrap_or(false)
            {
                let reqs = captured.lock().unwrap();
                assert_eq!(
                    reqs[0].headers.get("content-length").map(String::as_str),
                    Some("0"),
                    "{}",
                    vec.id
                );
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
            .unwrap_err();
        let ClientError::Api(api_err) = err else {
            panic!("vector {} expected Api error, got {err:?}", vec.id);
        };
        assert_eq!(
            api_err.code,
            vec.expected["errorCode"].as_str().unwrap(),
            "{}",
            vec.id
        );
        assert_eq!(
            api_err.cli_exit_code() as u8,
            vec.expected["cliExitCode"].as_u64().unwrap() as u8,
            "{}",
            vec.id
        );
        assert_eq!(
            api_err.retryable,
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
            assert_eq!(api_err.missing_scope.as_deref(), Some(ms), "{}", vec.id);
        }
        if let Some(rid) = vec.expected.get("requestId").and_then(|v| v.as_str()) {
            assert_eq!(api_err.request_id.as_deref(), Some(rid), "{}", vec.id);
        }
    }
}

#[tokio::test]
async fn dual_credential_routing_uses_api_key_for_inference_and_human_token_for_control_plane() {
    let (api_url, api_captured) = spawn_mock_server(vec![VectorResponse {
        status: 200,
        headers: BTreeMap::new(),
        body: serde_json::json!({"data": []}),
    }])
    .await;
    let (grid_url, grid_captured) = spawn_mock_server(vec![VectorResponse {
        status: 200,
        headers: BTreeMap::new(),
        body: serde_json::json!({"keys": []}),
    }])
    .await;

    let client = ForwardClient::new(ForwardClientConfig {
        api_base_url: api_url,
        grid_base_url: grid_url.clone(),
        auth_url: grid_url,
        auth: AuthMode::ApiKey("fwk_inference_only".to_string()),
        control_plane_auth: Some(AuthMode::ApiKey("human_session_jwt".to_string())),
        ..Default::default()
    })
    .unwrap();

    let _ = client.list_models().await.unwrap();
    let _ = client.op_list_api_keys(&[], None).await.unwrap();

    assert_eq!(
        api_captured.lock().unwrap()[0]
            .headers
            .get("authorization")
            .map(String::as_str),
        Some("Bearer fwk_inference_only")
    );
    assert_eq!(
        grid_captured.lock().unwrap()[0]
            .headers
            .get("authorization")
            .map(String::as_str),
        Some("Bearer human_session_jwt")
    );
}

#[test]
fn forward_host_allowlist_blocks_third_party_and_lookalike_hosts() {
    assert!(is_allowed_forward_host("https://api.fwdi.ai"));
    assert!(is_allowed_forward_host("https://bff.test.fwdi.ai"));
    assert!(is_allowed_forward_host("https://auth.fwdi.ai"));
    assert!(is_allowed_forward_host("http://127.0.0.1:8080"));
    assert!(is_allowed_forward_host("http://localhost:3000"));
    assert!(!is_allowed_forward_host("http://api.fwdi.ai"));
    assert!(!is_allowed_forward_host("https://evil-fwdi.ai"));
    assert!(!is_allowed_forward_host("https://fwdi.ai.evil.com"));
    assert!(!is_allowed_forward_host("https://example.com"));
}

#[tokio::test]
async fn two_axis_target_region_header_and_residency_audit_headers_roundtrip() {
    use fwdi_client::{
        EXECUTION_REGION_HEADER, RESIDENCY_MODE_HEADER, TARGET_REGION_HEADER,
        resolve_regional_endpoints,
    };

    assert_eq!(
        resolve_regional_endpoints("europe-west4", false),
        Some(("https://eu.api.fwdi.ai", "https://eu.bff.fwdi.ai"))
    );
    assert_eq!(
        resolve_regional_endpoints("eu-west-1", true),
        Some(("https://eu.api.test.fwdi.ai", "https://eu.bff.test.fwdi.ai"))
    );
    assert_eq!(
        resolve_regional_endpoints("us-central1", false),
        Some(("https://us.api.fwdi.ai", "https://us.bff.fwdi.ai"))
    );
    assert_eq!(resolve_regional_endpoints("global", false), None);

    let mut resp_headers = BTreeMap::new();
    resp_headers.insert(
        EXECUTION_REGION_HEADER.to_string(),
        "us-central1".to_string(),
    );
    resp_headers.insert(RESIDENCY_MODE_HEADER.to_string(), "flexible".to_string());

    let (api_url, api_captured) = spawn_mock_server(vec![VectorResponse {
        status: 200,
        headers: resp_headers,
        body: serde_json::json!({"data": []}),
    }])
    .await;

    let client = ForwardClient::new(ForwardClientConfig {
        api_base_url: api_url.clone(),
        grid_base_url: api_url.clone(),
        auth_url: api_url,
        target_region: Some("us-central1".to_string()),
        auth: AuthMode::ApiKey("fwk_eu_flex_key".to_string()),
        ..Default::default()
    })
    .unwrap();

    let _ = client.list_models().await.unwrap();
    assert_eq!(
        api_captured.lock().unwrap()[0]
            .headers
            .get(TARGET_REGION_HEADER)
            .map(String::as_str),
        Some("us-central1")
    );
    let audit = client
        .last_residency_headers()
        .expect("audit headers captured");
    assert_eq!(audit.execution_region.as_deref(), Some("us-central1"));
    assert_eq!(audit.residency_mode.as_deref(), Some("flexible"));
}
