use fwdi_client::{
    AuthMode, ClusterAuditLogsQuery, CreateBatchRequest, CreateDeploymentRequest,
    CreateFederationRuleRequest, CreateKeyRequest, CreateServiceAccountCredentialRequest,
    CreateServiceAccountRequest, CreateVolumeRequest, DelegateAgentRunRequest,
    EstimateAgentRunRequest, ForkSandboxRequest, ForwardClient, ForwardClientConfig, KvOffloadTier,
    ModelStorageSpec, SseEvent, SseParser, TrainingVolumeRecord, UpdateDeploymentRequest,
    UpdateServiceAccountRequest, VolumeStorageTier, VolumeStorageTierGroup, WeightCacheTier,
    build_localhost_redirect_uri, build_oauth_authorize_url, compute_pkce_s256_challenge,
    exchange_oauth_authorization_code, generate_oauth_state, generate_pkce_s256,
    register_oauth_client, validate_cidr, validate_cidr_allowlist,
};
use serde_json::json;
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

#[derive(Debug, Clone)]
struct RecordedCall {
    method: String,
    target: String,
    headers: BTreeMap<String, String>,
    body: Vec<u8>,
}

type MockResponder =
    Arc<dyn Fn(&RecordedCall) -> (u16, &'static str, Vec<(String, String)>, Vec<u8>) + Send + Sync>;

async fn read_http_request(socket: &mut tokio::net::TcpStream) -> Option<RecordedCall> {
    let mut raw = Vec::new();
    let mut buf = [0u8; 8192];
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

    let head_str = String::from_utf8_lossy(&raw[..header_end - 4]).to_string();
    let mut lines = head_str.lines();
    let first_line = lines.next().unwrap_or("");
    let mut parts = first_line.split_whitespace();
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

    Some(RecordedCall {
        method,
        target,
        headers,
        body,
    })
}

async fn spawn_router_server(responder: MockResponder) -> (String, Arc<Mutex<Vec<RecordedCall>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let calls = Arc::new(Mutex::new(Vec::<RecordedCall>::new()));
    let calls_bg = calls.clone();

    tokio::spawn(async move {
        while let Ok((mut socket, _)) = listener.accept().await {
            let Some(call) = read_http_request(&mut socket).await else {
                continue;
            };
            calls_bg.lock().unwrap().push(call.clone());
            let (status, content_type, extra_headers, body) = responder(&call);
            let mut head = format!(
                "HTTP/1.1 {status} OK\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n",
                body.len()
            );
            for (k, v) in extra_headers {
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
fn pkce_s256_matches_rfc7636_appendix_b_and_enforces_localhost_redirect() {
    // RFC 7636 Appendix B canonical test vector:
    let verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
    let expected = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
    assert_eq!(compute_pkce_s256_challenge(verifier), expected);

    let pair1 = generate_pkce_s256().unwrap();
    let pair2 = generate_pkce_s256().unwrap();
    assert_eq!(pair1.challenge_method, "S256");
    assert_eq!(pair1.verifier.len(), 43);
    assert_eq!(pair1.challenge.len(), 43);
    assert_ne!(pair1.verifier, pair2.verifier);
    assert_eq!(
        compute_pkce_s256_challenge(&pair1.verifier),
        pair1.challenge
    );

    let state = generate_oauth_state().unwrap();
    assert!(state.len() >= 32);

    let redirect = build_localhost_redirect_uri(45123);
    assert_eq!(redirect, "http://localhost:45123/callback");
    assert!(!redirect.contains("127.0.0.1"));

    let auth_url = build_oauth_authorize_url(
        "https://auth.fwdi.ai",
        "cli_client_1",
        &redirect,
        &pair1,
        &state,
        Some("openid profile"),
        Some("https://bff.fwdi.ai"),
    )
    .unwrap();
    let parsed = url::Url::parse(&auth_url).unwrap();
    assert_eq!(parsed.path(), "/v1/auth/oauth/authorize");
    let qp: BTreeMap<_, _> = parsed.query_pairs().into_owned().collect();
    assert_eq!(qp["response_type"], "code");
    assert_eq!(qp["code_challenge_method"], "S256");
    assert_eq!(qp["code_challenge"], pair1.challenge);
    assert_eq!(qp["redirect_uri"], "http://localhost:45123/callback");
    assert_eq!(qp["state"], state);
}

#[test]
fn sse_parser_handles_split_utf8_crlf_comments_and_done() {
    let mut parser = SseParser::new();
    let raw = "\u{feff}: keep-alive\r\n\r\ndata: {\"id\":\"1\",\"choices\":[{\"delta\":{\"content\":\"Olá \"}}]}\r\n\r\ndata: {\"id\":\"2\",\"choices\":[{\"delta\":{\"content\":\"mundo\"}}]}\n\ndata: [DONE]\n\n";
    let mut events = Vec::new();
    // Feed 3 bytes at a time to aggressively split UTF-8 characters and CRLF across chunks.
    for chunk in raw.as_bytes().chunks(3) {
        events.extend(parser.push_bytes(chunk));
    }
    events.extend(parser.finish());
    assert!(parser.is_done());
    assert_eq!(events.len(), 3);
    assert!(matches!(&events[0], SseEvent::Data(s) if s.contains("Olá ")));
    assert!(matches!(&events[1], SseEvent::Data(s) if s.contains("mundo")));
    assert_eq!(events[2], SseEvent::Done);
}

#[tokio::test]
async fn chat_completions_stream_injects_stream_flag_and_parses_sse_chunks() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let seen_req = Arc::new(Mutex::new(None::<RecordedCall>));
    let seen_bg = seen_req.clone();

    tokio::spawn(async move {
        if let Ok((mut socket, _)) = listener.accept().await
            && let Some(call) = read_http_request(&mut socket).await
        {
            *seen_bg.lock().unwrap() = Some(call);
            let sse_body = concat!(
                ": stream started\n\n",
                "data: {\"id\":\"chatcmpl_1\",\"object\":\"chat.completion.chunk\",\"created\":1700000000,\"model\":\"open/qwen3.8-flash\",\"choices\":[{\"index\":0,\"delta\":{\"role\":\"assistant\",\"content\":\"Hello\"}}]}\n\n",
                "data: {\"id\":\"chatcmpl_1\",\"object\":\"chat.completion.chunk\",\"created\":1700000000,\"model\":\"open/qwen3.8-flash\",\"choices\":[{\"index\":0,\"delta\":{\"content\":\", Forward!\"}}]}\n\n",
                "data: {\"id\":\"chatcmpl_1\",\"object\":\"chat.completion.chunk\",\"created\":1700000000,\"model\":\"open/qwen3.8-flash\",\"choices\":[{\"index\":0,\"delta\":{},\"finish_reason\":\"stop\"}]}\n\n",
                "data: [DONE]\n\n"
            );
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                sse_body.len(),
                sse_body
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
        auth: AuthMode::ApiKey("fwk_test_stream_1234567890".to_string()),
        ..Default::default()
    })
    .unwrap();

    let stream = client
        .chat_completions_stream(&json!({
            "model": "open/qwen3.8-flash",
            "messages": [{"role": "user", "content": "Say hello"}]
        }))
        .await
        .unwrap();

    let text = stream.collect_text().await.unwrap();
    assert_eq!(text, "Hello, Forward!");

    let recorded = seen_req.lock().unwrap().clone().unwrap();
    assert_eq!(recorded.method, "POST");
    assert_eq!(recorded.target, "/v1/chat/completions");
    assert_eq!(
        recorded.headers.get("accept").map(String::as_str),
        Some("text/event-stream")
    );
    let req_json: serde_json::Value = serde_json::from_slice(&recorded.body).unwrap();
    assert_eq!(req_json["stream"], json!(true));
}

#[tokio::test]
async fn oauth_pkce_registration_exchange_and_refresh_flow() {
    let (auth_url, calls) = spawn_router_server(Arc::new(|call| {
        match (call.method.as_str(), call.target.as_str()) {
            ("POST", "/v1/auth/oauth/register") => {
                let body: serde_json::Value = serde_json::from_slice(&call.body).unwrap();
                assert_eq!(body["redirect_uris"][0], "http://localhost:41234/callback");
                assert_eq!(body["token_endpoint_auth_method"], "none");
                let resp = json!({
                    "client_id": "mcp_client_rust_test",
                    "client_name": body["client_name"],
                    "redirect_uris": body["redirect_uris"],
                    "grant_types": ["authorization_code", "refresh_token"],
                    "response_types": ["code"],
                    "token_endpoint_auth_method": "none"
                });
                (
                    201,
                    "application/json",
                    vec![],
                    serde_json::to_vec(&resp).unwrap(),
                )
            }
            ("POST", "/v1/auth/token") => {
                let form_str = String::from_utf8_lossy(&call.body);
                if form_str.contains("grant_type=authorization_code") {
                    assert!(form_str.contains("code=test_code_abc"));
                    assert!(
                        form_str.contains("redirect_uri=http%3A%2F%2Flocalhost%3A41234%2Fcallback")
                    );
                    let resp = json!({
                        "access_token": "jwt_initial_token",
                        "refresh_token": "rt_initial_refresh",
                        "token_type": "Bearer",
                        "expires_in": 900
                    });
                    (
                        200,
                        "application/json",
                        vec![],
                        serde_json::to_vec(&resp).unwrap(),
                    )
                } else if form_str.contains("grant_type=refresh_token") {
                    let resp = json!({
                        "access_token": "jwt_rotated_token",
                        "refresh_token": "rt_rotated_refresh",
                        "token_type": "Bearer",
                        "expires_in": 900
                    });
                    (
                        200,
                        "application/json",
                        vec![],
                        serde_json::to_vec(&resp).unwrap(),
                    )
                } else {
                    (
                        400,
                        "application/json",
                        vec![],
                        b"{\"code\":\"INVALID_GRANT\"}".to_vec(),
                    )
                }
            }
            ("GET", "/v1/models") => {
                let auth = call
                    .headers
                    .get("authorization")
                    .map(String::as_str)
                    .unwrap_or("");
                if auth == "Bearer jwt_initial_token" {
                    (
                        401,
                        "application/json",
                        vec![],
                        b"{\"code\":\"TOKEN_EXPIRED\",\"message\":\"expired\"}".to_vec(),
                    )
                } else {
                    assert_eq!(auth, "Bearer jwt_rotated_token");
                    (200, "application/json", vec![], b"{\"data\":[]}".to_vec())
                }
            }
            _ => (
                404,
                "application/json",
                vec![],
                b"{\"code\":\"NOT_FOUND\"}".to_vec(),
            ),
        }
    }))
    .await;

    let http = reqwest::Client::new();
    let redirect = build_localhost_redirect_uri(41234);
    let reg = register_oauth_client(&http, &auth_url, "Forward CLI", &redirect, None)
        .await
        .unwrap();
    assert_eq!(reg.client_id, "mcp_client_rust_test");

    let pkce = generate_pkce_s256().unwrap();
    let tok = exchange_oauth_authorization_code(
        &http,
        &auth_url,
        &reg.client_id,
        "test_code_abc",
        &redirect,
        &pkce.verifier,
        Some("https://api.fwdi.ai"),
    )
    .await
    .unwrap();
    assert_eq!(tok.access_token, "jwt_initial_token");
    assert_eq!(tok.refresh_token.as_deref(), Some("rt_initial_refresh"));

    // Verify AuthMode::OAuthTokens transparently refreshes on 401 and retries.
    let client = ForwardClient::new(ForwardClientConfig {
        api_base_url: auth_url.clone(),
        grid_base_url: auth_url.clone(),
        auth_url: auth_url.clone(),
        auth: AuthMode::OAuthTokens {
            access_token: tok.access_token,
            refresh_token: tok.refresh_token,
            client_id: Some(reg.client_id),
            auth_url,
        },
        ..Default::default()
    })
    .unwrap();

    let models = client.list_models().await.unwrap();
    assert_eq!(models["data"], json!([]));
    assert!(calls.lock().unwrap().len() >= 4);
}

#[tokio::test]
async fn all_resource_domains_route_with_strict_audience_separation() {
    let poll_counter = Arc::new(Mutex::new(0usize));
    let poll_bg = poll_counter.clone();

    let (base_url, calls) = spawn_router_server(Arc::new(move |call| {
        let path = call.target.split('?').next().unwrap_or(&call.target);
        match (call.method.as_str(), path) {
            ("POST", "/v1/oauth/token") => {
                let body: serde_json::Value = serde_json::from_slice(&call.body).unwrap();
                let res = body["resource"].as_str().unwrap_or("unknown");
                let resp = json!({
                    "access_token": format!("jwt_{res}"),
                    "token_type": "Bearer",
                    "expires_in": 900
                });
                (
                    200,
                    "application/json",
                    vec![],
                    serde_json::to_vec(&resp).unwrap(),
                )
            }
            ("GET", "/.well-known/openid-configuration") => (
                200,
                "application/json",
                vec![],
                b"{\"issuer\":\"https://auth.fwdi.ai\"}".to_vec(),
            ),
            ("GET", "/health") => (
                200,
                "application/json",
                vec![],
                b"{\"status\":\"ok\"}".to_vec(),
            ),
            ("GET", "/v1/files/file_1/content") => (
                200,
                "application/octet-stream",
                vec![],
                b"binary-file-payload".to_vec(),
            ),
            ("GET", "/v1/audit/export") => (
                200,
                "text/plain",
                vec![],
                b"{\"event\":\"audit_1\"}\n".to_vec(),
            ),
            ("GET", "/v1/batches/bat_1") => {
                let mut cnt = poll_bg.lock().unwrap();
                *cnt += 1;
                if *cnt == 1 {
                    (
                        200,
                        "application/json",
                        vec![("X-Poll-After".to_string(), "0.01".to_string())],
                        b"{\"id\":\"bat_1\",\"status\":\"in_progress\"}".to_vec(),
                    )
                } else {
                    (
                        200,
                        "application/json",
                        vec![],
                        b"{\"id\":\"bat_1\",\"status\":\"completed\"}".to_vec(),
                    )
                }
            }
            // Simulate api `/v1/agent/estimate` 404 triggering fallback to grid `/v1/agents/estimate`.
            ("POST", "/v1/agent/estimate") => (
                404,
                "application/json",
                vec![],
                b"{\"code\":\"NOT_FOUND\"}".to_vec(),
            ),
            ("POST", "/v1/keys") => {
                let resp = json!({
                    "key": {"id": "key_new_1", "name": "rotated", "purpose": "inference"},
                    "secret": "fwk_live_new_rotated_secret_987654"
                });
                (
                    200,
                    "application/json",
                    vec![],
                    serde_json::to_vec(&resp).unwrap(),
                )
            }
            ("DELETE", "/v1/keys/key_old_1") => (204, "application/json", vec![], Vec::new()),
            _ => {
                let resp = json!({
                    "ok": true,
                    "method": call.method,
                    "target": call.target,
                    "auth": call.headers.get("authorization"),
                });
                (
                    200,
                    "application/json",
                    vec![],
                    serde_json::to_vec(&resp).unwrap(),
                )
            }
        }
    }))
    .await;

    let client = ForwardClient::new(ForwardClientConfig {
        api_base_url: base_url.clone(),
        grid_base_url: base_url.clone(),
        auth_url: base_url.clone(),
        api_audience: Some("https://api.fwdi.ai".to_string()),
        grid_audience: Some("https://bff.fwdi.ai".to_string()),
        org_id: Some("org_test_1".to_string()),
        skip_real_sleep: true,
        auth: AuthMode::ClientCredentials {
            client_id: "svc_test".to_string(),
            client_secret: "fwsa_secret_0123456789".to_string(),
            auth_url: base_url.clone(),
            scopes: vec![],
        },
        ..Default::default()
    })
    .unwrap();

    // 1. Service accounts (auth audience = auth_url)
    let sa_list = client.list_service_accounts(None).await.unwrap();
    assert_eq!(
        sa_list["target"],
        "/v1/organizations/org_test_1/service-accounts"
    );
    assert_eq!(sa_list["auth"], format!("Bearer jwt_{base_url}"));
    client.get_service_account("svc_1", None).await.unwrap();
    client
        .create_service_account(
            &CreateServiceAccountRequest {
                name: "ci".to_string(),
                owner_contact: "ops@example.com".to_string(),
                scopes: vec!["deployments:read".to_string()],
                description: None,
                issue_initial_credential: true,
                credential_name: Some("init".to_string()),
                expires_in_days: 90,
            },
            None,
        )
        .await
        .unwrap();
    client
        .update_service_account("svc_1", &UpdateServiceAccountRequest::default(), None)
        .await
        .unwrap();
    let dis = client
        .set_service_account_status("svc_1", false, None)
        .await
        .unwrap();
    assert!(dis["target"].as_str().unwrap().ends_with("/svc_1/disable"));
    let en = client
        .set_service_account_status("svc_1", true, None)
        .await
        .unwrap();
    assert!(en["target"].as_str().unwrap().ends_with("/svc_1/enable"));
    client
        .create_service_account_credential(
            "svc_1",
            &CreateServiceAccountCredentialRequest::default(),
            None,
        )
        .await
        .unwrap();
    client
        .revoke_service_account_credential("svc_1", "cred_1", None)
        .await
        .unwrap();
    client.list_federation_rules("svc_1", None).await.unwrap();
    client
        .create_federation_rule(
            "svc_1",
            &CreateFederationRuleRequest {
                name: "gh".to_string(),
                provider: "github_actions".to_string(),
                issuer: "https://token.actions.githubusercontent.com".to_string(),
                audience: "https://auth.fwdi.ai".to_string(),
                subject_match: json!({"repository": "fwdi-ai/fwdi-rs"}),
                pinned_jwks_json: None,
            },
            None,
        )
        .await
        .unwrap();
    client
        .delete_federation_rule("svc_1", "rule_1", None)
        .await
        .unwrap();
    client.delete_service_account("svc_1", None).await.unwrap();

    // 2. Files (grid audience)
    let files = client.list_files(Some("batch")).await.unwrap();
    assert_eq!(files["target"], "/v1/files?purpose=batch");
    assert_eq!(files["auth"], "Bearer jwt_https://bff.fwdi.ai");
    client.get_file("file_1").await.unwrap();
    let up = client
        .upload_file("input.jsonl", b"{\"a\":1}\n".to_vec(), "batch")
        .await
        .unwrap();
    assert_eq!(up["target"], "/v1/files");
    let dl = client.download_file("file_1").await.unwrap();
    assert_eq!(dl, b"binary-file-payload");
    client.delete_file("file_1").await.unwrap();

    // 3. Batches (grid audience + X-Poll-After wait)
    client.list_batches().await.unwrap();
    client
        .create_batch(&CreateBatchRequest::new("file_1"), None)
        .await
        .unwrap();
    let (done_batch, polls) = client
        .wait_for_batch("bat_1", &["completed", "failed"], 5)
        .await
        .unwrap();
    assert_eq!(done_batch["status"], "completed");
    assert_eq!(polls, 2);
    client.cancel_batch("bat_1").await.unwrap();

    // 4. Agents (api with 404 fallback to grid)
    client.get_agent_catalog().await.unwrap();
    let est = client
        .estimate_agent_run(&EstimateAgentRunRequest {
            goal: "triage".to_string(),
            tools: vec![],
            tier_policy: "flash-first".to_string(),
            history_length: 0,
        })
        .await
        .unwrap();
    assert_eq!(est["target"], "/v1/agents/estimate");
    assert_eq!(est["auth"], "Bearer jwt_https://bff.fwdi.ai");
    let del = client
        .delegate_agent_run(
            &DelegateAgentRunRequest {
                goal: "triage".to_string(),
                agent_id: "forward_triage".to_string(),
                tools: vec![],
                budget: None,
                max_acu: Some(2.0),
                grounding: "strict".to_string(),
                latency_class: "standard".to_string(),
                context: None,
            },
            None,
        )
        .await
        .unwrap();
    assert_eq!(del["target"], "/v1/agent/delegate");
    assert_eq!(del["auth"], "Bearer jwt_https://api.fwdi.ai");
    client.list_agent_runs(Some(10)).await.unwrap();
    client.get_agent_run("run_1").await.unwrap();
    client.get_agent_receipt("run_1").await.unwrap();
    client
        .resume_agent_run("run_1", "approve", Some("lgtm"))
        .await
        .unwrap();
    client.cancel_agent_run("run_1").await.unwrap();

    // 5. Usage & Keys (grid audience)
    client
        .get_usage_summary(Some("2026-01-01"), Some("2026-01-31"))
        .await
        .unwrap();
    client.get_usage_alerts().await.unwrap();
    client.get_usage_quota().await.unwrap();
    client
        .check_usage_authorization(5.0, Some(10))
        .await
        .unwrap();
    client.list_keys().await.unwrap();
    let rot = client
        .rotate_key(
            "key_old_1",
            &CreateKeyRequest {
                name: "rotated".to_string(),
                purpose: Some("inference".to_string()),
            },
            None,
        )
        .await
        .unwrap();
    assert_eq!(rot.status, "rotated");
    assert!(rot.old_key_revoked);
    assert_eq!(rot.new_key_id, "key_new_1");
    assert!(
        client
            .create_key(
                &CreateKeyRequest {
                    name: "bad".to_string(),
                    purpose: Some("invalid_purpose".to_string()),
                },
                None
            )
            .await
            .is_err()
    );

    // 6. Clusters (grid audience)
    client.list_clusters().await.unwrap();
    client.get_cluster("clu_1").await.unwrap();
    let kc = client
        .get_cluster_kubeconfig("clu_1", Some("bearer"))
        .await
        .unwrap();
    assert_eq!(kc["target"], "/v1/clusters/clu_1/kubeconfig?authMode=token");
    let ch = client.get_cluster_health("clu_1").await.unwrap();
    assert!(ch["observability"].is_object());
    assert!(ch["provisioningStatus"].is_object());
    client.list_cluster_events("clu_1").await.unwrap();
    let sla = client.get_cluster_sla("clu_1", Some("prod")).await.unwrap();
    assert!(sla["snapshot"].is_object());
    assert!(sla["reconciliation"].is_object());
    let al = client
        .get_cluster_audit_logs(
            "clu_1",
            &ClusterAuditLogsQuery {
                verb: Some("create".to_string()),
                limit: Some(25),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert!(al["target"].as_str().unwrap().contains("verb=create"));

    // 6b. FCLI-41d & ownerOrgId disambiguation + exit code 20
    let shared = client.list_shared_clusters(true).await.unwrap();
    assert_eq!(shared["target"], "/v1/clusters/shared?assignedToMe=true");
    let conn = client
        .get_cluster_connection_info("clu_1", Some("org_owner_1"))
        .await
        .unwrap();
    assert_eq!(
        conn["target"],
        "/v1/clusters/clu_1/connection-info?ownerOrgId=org_owner_1"
    );
    let auth_cat = client.get_cluster_action_authority().await.unwrap();
    assert_eq!(auth_cat["target"], "/v1/clusters/action-authority");
    let acting = client.with_acting_for(Some("org_owner_1"), Some("careq_1"));
    acting.get_cluster("clu_1").await.unwrap();
    {
        let recorded = calls.lock().unwrap();
        let last = recorded.last().unwrap();
        assert_eq!(
            last.headers.get("x-fwdi-act-for-org").map(String::as_str),
            Some("org_owner_1")
        );
        assert_eq!(
            last.headers
                .get("x-fwdi-action-request-id")
                .map(String::as_str),
            Some("careq_1")
        );
    }
    let req_create = acting
        .create_cluster_action_request(
            "clu_1",
            &json!({
                "ownerOrgId": "org_owner_1",
                "action": "reboot",
                "summary": "Reboot node",
                "reason": "Clear stuck NVLink",
                "machineIds": ["node-gpu-01"],
            }),
        )
        .await
        .unwrap();
    assert_eq!(req_create["target"], "/v1/clusters/clu_1/action-requests");
    acting
        .list_cluster_action_requests("clu_1", Some("PENDING"))
        .await
        .unwrap();
    acting
        .get_cluster_action_request("clu_1", "careq_1")
        .await
        .unwrap();
    acting
        .decide_cluster_action_request("clu_1", "careq_1", "approve", Some("OK"))
        .await
        .unwrap();
    acting
        .create_cluster_maintenance_window(
            "clu_1",
            &json!({
                "approvedOrgId": "org_res",
                "allowedActions": ["upgrade"],
                "startsAt": "2026-12-25T00:00:00Z",
                "endsAt": "2026-12-25T04:00:00Z",
            }),
        )
        .await
        .unwrap();
    acting
        .list_cluster_maintenance_windows("clu_1", false)
        .await
        .unwrap();
    acting
        .revoke_cluster_maintenance_window("clu_1", "cmwin_1")
        .await
        .unwrap();

    // 409 OWNER_AGREEMENT_REQUIRED maps to CliExitCode::AwaitingOwnerAgreement (20)
    let api_err = fwdi_client::ForwardApiError::from_http(
        409,
        &reqwest::header::HeaderMap::new(),
        r#"{"code":"CONFLICT","detail":{"code":"OWNER_AGREEMENT_REQUIRED","message":"Owner agreement required"}}"#,
    );
    assert_eq!(
        api_err.cli_exit_code(),
        fwdi_client::CliExitCode::AwaitingOwnerAgreement
    );
    assert_eq!(api_err.cli_exit_code().as_i32(), 20);

    // 7. Sandboxes, Training, Evals, Volumes, Compute, Templates, Apps, Audit, Health
    client.list_sandboxes().await.unwrap();
    client
        .create_sandbox(&json!({"name": "sbx1"}), None)
        .await
        .unwrap();
    client.get_sandbox("sbx_1").await.unwrap();
    client.exec_sandbox("sbx_1", "ls -la", None).await.unwrap();
    client
        .snapshot_sandbox("sbx_1", Some("snap1"))
        .await
        .unwrap();
    client
        .fork_sandbox("sbx_1", &ForkSandboxRequest::default())
        .await
        .unwrap();
    client.delete_sandbox("sbx_1").await.unwrap();

    client.list_training_jobs().await.unwrap();
    client.get_training_job("job_1").await.unwrap();
    client
        .submit_training_job(&json!({"model": "open/qwen3.8-flash"}), None)
        .await
        .unwrap();
    let tp = client
        .pause_training_job("job_1", Some("pause"))
        .await
        .unwrap();
    assert_eq!(tp["target"], "/v1/training/jobs/job_1:pause");
    let tr = client.resume_training_job("job_1").await.unwrap();
    assert_eq!(tr["target"], "/v1/training/jobs/job_1:resume");
    let tc = client.cancel_training_job("job_1").await.unwrap();
    assert_eq!(tc["target"], "/v1/training/jobs/job_1:cancel");
    client.list_training_checkpoints("job_1").await.unwrap();
    client.list_datasets().await.unwrap();

    client.list_evals().await.unwrap();
    client
        .run_eval(&json!({"environmentSlug": "math"}), None)
        .await
        .unwrap();
    client.score_eval(&json!({"prompt": "1+1"})).await.unwrap();
    client.get_eval_leaderboard(Some("math")).await.unwrap();

    client.list_volumes().await.unwrap();
    client
        .create_volume(&json!({"name": "v1", "sizeGib": 50}))
        .await
        .unwrap();
    client.delete_volume("vol_1").await.unwrap();

    client.list_compute_skus().await.unwrap();
    client.list_compute_instances().await.unwrap();
    client
        .launch_compute_instance(&json!({"skuId": "h200-8x"}), None)
        .await
        .unwrap();
    client.terminate_compute_instance("alloc_1").await.unwrap();

    client.list_templates().await.unwrap();
    let td = client.dry_run_template("org/triage", None).await.unwrap();
    assert_eq!(td["target"], "/v1/templates/org/triage:dry-run");

    client.list_apps().await.unwrap();
    client.get_app("support-bot").await.unwrap();
    client.list_app_approvals("support-bot").await.unwrap();
    client
        .decide_app_approval("support-bot", "apr_1", "approve", Some("ok"))
        .await
        .unwrap();

    let audit_text = client.export_audit("jsonl").await.unwrap();
    assert!(audit_text.contains("audit_1"));
    assert!(client.export_audit("xml").await.is_err());

    let probe_report = client.probe_endpoints().await;
    assert!(probe_report.all_reachable);
    assert_eq!(probe_report.probes.len(), 3);

    // Path traversal fail-closed guard:
    assert!(client.get_file("../etc/passwd").await.is_err());
    assert!(!calls.lock().unwrap().is_empty());
}

#[tokio::test]
async fn rotate_key_retains_old_key_when_verification_fails_and_probes_detect_unhealthy_hosts() {
    let (base_url, calls) = spawn_router_server(Arc::new(|call| {
        let path = call.target.split('?').next().unwrap_or(&call.target);
        match (call.method.as_str(), path) {
            ("POST", "/v1/keys") => {
                let resp = json!({
                    "id": "key_candidate",
                    "secret": "fwk_live_candidate_secret_11223344"
                });
                (
                    200,
                    "application/json",
                    vec![],
                    serde_json::to_vec(&resp).unwrap(),
                )
            }
            ("GET", "/v1/models") => (
                401,
                "application/json",
                vec![],
                b"{\"code\":\"AUTH_REQUIRED\",\"message\":\"invalid key\"}".to_vec(),
            ),
            ("GET", "/health") => (
                503,
                "application/json",
                vec![],
                b"{\"code\":\"SERVICE_UNAVAILABLE\",\"message\":\"degraded\"}".to_vec(),
            ),
            ("GET", "/.well-known/openid-configuration") => (
                200,
                "application/json",
                vec![],
                b"{\"issuer\":\"https://auth.fwdi.ai\"}".to_vec(),
            ),
            ("GET", "/v1/agent/runs/run_fallback") | ("GET", "/v1/agents/runs/run_fallback") => (
                404,
                "application/json",
                vec![],
                b"{\"code\":\"NOT_FOUND\"}".to_vec(),
            ),
            ("GET", "/v1/agents/runs") => {
                let resp = json!({"runs": [{"runId": "run_fallback", "status": "completed"}]});
                (
                    200,
                    "application/json",
                    vec![],
                    serde_json::to_vec(&resp).unwrap(),
                )
            }
            _ => (
                500,
                "application/json",
                vec![],
                b"{\"code\":\"UNEXPECTED\"}".to_vec(),
            ),
        }
    }))
    .await;

    let client = ForwardClient::new(ForwardClientConfig {
        api_base_url: base_url.clone(),
        grid_base_url: base_url.clone(),
        auth_url: base_url,
        auth: AuthMode::ApiKey("fwk_live_existing_1234567890".to_string()),
        ..Default::default()
    })
    .unwrap();

    let rotated = client
        .rotate_key(
            "key_old_keep",
            &CreateKeyRequest {
                name: "candidate".to_string(),
                purpose: Some("inference".to_string()),
            },
            None,
        )
        .await
        .unwrap();
    assert_eq!(rotated.status, "verification_failed_old_key_retained");
    assert!(!rotated.old_key_revoked);
    assert!(rotated.verification_error.is_some());
    assert!(
        !calls
            .lock()
            .unwrap()
            .iter()
            .any(|c| c.method == "DELETE" && c.target.contains("key_old_keep"))
    );

    let report = client.probe_endpoints().await;
    assert!(!report.all_reachable);
    assert!(report.probes[0].reachable); // auth openid-configuration returned 200
    assert!(!report.probes[1].reachable); // grid /health returned 401
    assert!(!report.probes[2].reachable); // api /health returned 401

    let run = client.get_agent_run("run_fallback").await.unwrap();
    assert_eq!(run["status"], "completed");
}

#[tokio::test]
async fn bodyless_post_requests_send_content_length_zero_and_single_flight_dedups_tokens() {
    let token_calls = Arc::new(Mutex::new(0usize));
    let token_calls_bg = token_calls.clone();

    let (base_url, calls) = spawn_router_server(Arc::new(move |call| {
        let path = call.target.split('?').next().unwrap_or(&call.target);
        match (call.method.as_str(), path) {
            ("POST", "/v1/oauth/token") => {
                *token_calls_bg.lock().unwrap() += 1;
                std::thread::sleep(std::time::Duration::from_millis(40));
                let resp = json!({
                    "access_token": "jwt_single_flight",
                    "token_type": "Bearer",
                    "expires_in": 900
                });
                (
                    200,
                    "application/json",
                    vec![],
                    serde_json::to_vec(&resp).unwrap(),
                )
            }
            ("POST", p) => {
                assert_eq!(
                    call.headers.get("content-length").map(String::as_str),
                    Some("0"),
                    "bodyless POST to {p} must send Content-Length: 0 for GCP LB compatibility"
                );
                (
                    200,
                    "application/json",
                    vec![],
                    serde_json::to_vec(&json!({"ok": true, "path": p})).unwrap(),
                )
            }
            ("GET", "/v1/models") => (200, "application/json", vec![], b"{\"data\":[]}".to_vec()),
            _ => (200, "application/json", vec![], b"{}".to_vec()),
        }
    }))
    .await;

    let client = ForwardClient::new(ForwardClientConfig {
        api_base_url: base_url.clone(),
        grid_base_url: base_url.clone(),
        auth_url: base_url.clone(),
        org_id: Some("org_1".to_string()),
        auth: AuthMode::ClientCredentials {
            client_id: "svc_1".to_string(),
            client_secret: "fwsa_test_secret_12345678".to_string(),
            auth_url: base_url,
            scopes: vec![],
        },
        ..Default::default()
    })
    .unwrap();

    // Concurrent calls for the same audience should issue exactly 1 /v1/oauth/token exchange.
    let (r1, r2, r3) = tokio::join!(
        client.list_models(),
        client.list_models(),
        client.list_models(),
    );
    r1.unwrap();
    r2.unwrap();
    r3.unwrap();
    assert_eq!(*token_calls.lock().unwrap(), 1);

    // Every bodyless POST must send Content-Length: 0.
    client
        .set_service_account_status("svc_1", false, None)
        .await
        .unwrap();
    client
        .set_service_account_status("svc_1", true, None)
        .await
        .unwrap();
    client.cancel_batch("bat_1").await.unwrap();
    client.cancel_agent_run("run_1").await.unwrap();
    client.resume_training_job("job_1").await.unwrap();
    client.cancel_training_job("job_1").await.unwrap();
    client.snapshot_sandbox("sbx_1", None).await.unwrap();
    assert!(calls.lock().unwrap().len() >= 10);
}

#[test]
fn cidr_validation_normalizes_ipv4_ipv6_and_fails_closed_on_invalid_entries() {
    assert_eq!(validate_cidr("203.0.113.7/32").unwrap(), "203.0.113.7/32");
    assert_eq!(
        validate_cidr("198.51.100.42/24").unwrap(),
        "198.51.100.0/24"
    );
    assert_eq!(validate_cidr("2001:db8::1/128").unwrap(), "2001:db8::1/128");
    assert_eq!(validate_cidr("2001:db8::1/32").unwrap(), "2001:db8::/32");

    let deduped = validate_cidr_allowlist(
        &[
            "203.0.113.7/32".to_string(),
            "203.0.113.7/32".to_string(),
            "2001:db8::1/128".to_string(),
        ],
        "sshAllowedCidrs",
        true,
    )
    .unwrap();
    assert_eq!(deduped, vec!["203.0.113.7/32", "2001:db8::1/128"]);

    assert!(validate_cidr_allowlist(&[], "sshAllowedCidrs", true).is_err());
    for bad in [
        "",
        "   ",
        "203.0.113.7",
        "203.0.113.7/33",
        "203.0.113.7/08",
        "203.0.113.7/32/24",
        "999.0.0.1/32",
        "2001:db8::1/129",
        "not-a-cidr/24",
    ] {
        assert!(validate_cidr(bad).is_err(), "expected {bad:?} to fail");
    }

    let too_many: Vec<String> = (0..65).map(|i| format!("192.0.2.{i}/32")).collect();
    assert!(validate_cidr_allowlist(&too_many, "allowedCidrs", true).is_err());
}

#[tokio::test]
async fn compute_pods_sandbox_parity_and_serverless_messages_enforce_wire_contract_and_fail_closed_cidrs()
 {
    let (base_url, calls) = spawn_router_server(Arc::new(|call| {
        let path = call.target.split('?').next().unwrap_or(&call.target);
        match (call.method.as_str(), path) {
            ("POST", "/v1/oauth/token") => {
                let body: serde_json::Value = serde_json::from_slice(&call.body).unwrap();
                let res = body["resource"].as_str().unwrap_or("unknown");
                let resp = json!({
                    "access_token": format!("jwt_{res}"),
                    "token_type": "Bearer",
                    "expires_in": 900
                });
                (
                    200,
                    "application/json",
                    vec![],
                    serde_json::to_vec(&resp).unwrap(),
                )
            }
            _ => {
                let req_json: Option<serde_json::Value> = if call.body.is_empty() {
                    None
                } else {
                    serde_json::from_slice(&call.body).ok()
                };
                let resp = json!({
                    "ok": true,
                    "method": call.method,
                    "target": call.target,
                    "auth": call.headers.get("authorization"),
                    "idempotencyKey": call.headers.get("idempotency-key"),
                    "body": req_json,
                });
                (
                    200,
                    "application/json",
                    vec![],
                    serde_json::to_vec(&resp).unwrap(),
                )
            }
        }
    }))
    .await;

    let client = ForwardClient::new(ForwardClientConfig {
        api_base_url: base_url.clone(),
        grid_base_url: base_url.clone(),
        auth_url: base_url.clone(),
        api_audience: Some("https://api.fwdi.ai".to_string()),
        grid_audience: Some("https://bff.fwdi.ai".to_string()),
        org_id: Some("org_test_1".to_string()),
        auth: AuthMode::ClientCredentials {
            client_id: "svc_test".to_string(),
            client_secret: "fwsa_secret_0123456789".to_string(),
            auth_url: base_url,
            scopes: vec![],
        },
        ..Default::default()
    })
    .unwrap();

    // 1. Serverless Messages API (`POST /v1/messages`) uses api.fwdi.ai audience.
    let msg = client
        .messages_create(&json!({
            "model": "open/qwen3.8-flash",
            "max_tokens": 128,
            "messages": [{"role": "user", "content": "Hello"}]
        }))
        .await
        .unwrap();
    assert_eq!(msg["method"], "POST");
    assert_eq!(msg["target"], "/v1/messages");
    assert_eq!(msg["auth"], "Bearer jwt_https://api.fwdi.ai");
    assert_eq!(msg["body"]["max_tokens"], 128);

    // 2. Fail-closed client-side CIDR checks reject before any HTTP request is issued.
    let count_before_fail_closed = calls.lock().unwrap().len();
    assert!(
        client
            .create_compute_pod(
                &json!({"name": "p1", "image": "alpine:3.20", "sshEnabled": true}),
                None
            )
            .await
            .is_err()
    );
    assert!(
        client
            .create_compute_pod(
                &json!({
                    "name": "p1",
                    "image": "alpine:3.20",
                    "sshEnabled": true,
                    "sshAllowedCidrs": ["203.0.113.7"]
                }),
                None
            )
            .await
            .is_err()
    );
    assert!(
        client
            .create_compute_pod(
                &json!({
                    "name": "p1",
                    "image": "alpine:3.20",
                    "ports": [{"containerPort": 5432, "protocol": "tcp"}]
                }),
                None
            )
            .await
            .is_err()
    );
    assert!(
        client
            .create_pod_tunnel("pod_1", &json!({"targetPort": 5432, "protocol": "tcp"}))
            .await
            .is_err()
    );
    assert!(
        client
            .create_compute_pod_ssh_token("pod_1", Some(&json!({"allowedCidrs": ["bad"]})))
            .await
            .is_err()
    );
    assert!(
        client
            .create_sandbox_ssh_token("sbx_1", Some(&json!({"allowedCidrs": []})))
            .await
            .is_err()
    );
    assert_eq!(
        calls.lock().unwrap().len(),
        count_before_fail_closed,
        "fail-closed CIDR validation must reject locally before any HTTP call"
    );

    // 3. Valid Compute Pod lifecycle calls (grid audience + idempotency key on create).
    let created = client
        .create_compute_pod(
            &json!({
                "name": "gpu-dev",
                "image": "pytorch/pytorch:2.4",
                "sshEnabled": true,
                "sshAllowedCidrs": ["203.0.113.7/32"],
                "ports": [
                    {"containerPort": 8000, "protocol": "http"},
                    {"containerPort": 5432, "protocol": "tcp", "allowedCidrs": ["2001:db8::1/128"]}
                ]
            }),
            Some("idem-pod-1"),
        )
        .await
        .unwrap();
    assert_eq!(created["target"], "/v1/compute/pods");
    assert_eq!(created["auth"], "Bearer jwt_https://bff.fwdi.ai");
    assert_eq!(created["idempotencyKey"], "idem-pod-1");

    let listed = client
        .list_compute_pods_with_query(&[
            ("status".to_string(), "running".to_string()),
            ("computeKind".to_string(), "gpu".to_string()),
            ("limit".to_string(), "10".to_string()),
        ])
        .await
        .unwrap();
    assert_eq!(
        listed["target"],
        "/v1/compute/pods?status=running&computeKind=gpu&limit=10"
    );

    let logs = client
        .get_compute_pod_logs("pod_1", Some(150), Some(300), true)
        .await
        .unwrap();
    assert_eq!(
        logs["target"],
        "/v1/compute/pods/pod_1/logs?tailLines=150&sinceSeconds=300&timestamps=true"
    );

    let ssh_tok = client
        .create_compute_pod_ssh_token(
            "pod_1",
            Some(&json!({"allowedCidrs": ["203.0.113.7/32"], "ttlSeconds": 300})),
        )
        .await
        .unwrap();
    assert_eq!(ssh_tok["target"], "/v1/compute/pods/pod_1/ssh-token");

    let tcp_tun = client
        .create_pod_tunnel(
            "pod_1",
            &json!({
                "targetPort": 5432,
                "protocol": "tcp",
                "allowedCidrs": ["198.51.100.0/24"]
            }),
        )
        .await
        .unwrap();
    assert_eq!(tcp_tun["target"], "/v1/compute/pods/pod_1/tunnels");

    // 4. Sandbox parity endpoints on grid audience.
    let paused = client.pause_sandbox("sbx_1").await.unwrap();
    assert_eq!(paused["target"], "/v1/sandboxes/sbx_1/pause");
    let resumed = client.resume_sandbox("sbx_1").await.unwrap();
    assert_eq!(resumed["target"], "/v1/sandboxes/sbx_1/resume");
    let ckpt = client.checkpoint_sandbox("sbx_1").await.unwrap();
    assert_eq!(ckpt["target"], "/v1/sandboxes/sbx_1/checkpoint");
    let sbx_ssh = client
        .create_sandbox_ssh_token(
            "sbx_1",
            Some(&json!({"allowedCidrs": ["203.0.113.7/32"], "ttlSeconds": 600})),
        )
        .await
        .unwrap();
    assert_eq!(sbx_ssh["target"], "/v1/sandboxes/sbx_1/ssh-token");
    let upgraded = client
        .upgrade_sandbox_openshell("sbx_1", "dedicated_openshell_c4a")
        .await
        .unwrap();
    assert_eq!(upgraded["target"], "/v1/sandboxes/sbx_1/upgrade-openshell");
    assert_eq!(upgraded["body"]["targetTier"], "dedicated_openshell_c4a");
    let nets = client.list_sandbox_networks().await.unwrap();
    assert_eq!(nets["target"], "/v1/sandboxes/networks");
    let created_net = client
        .create_sandbox_network(&json!({
            "name": "agent-mesh",
            "rules": [{"sourceTag": "web", "targetTag": "db", "port": 5432, "protocol": "tcp"}]
        }))
        .await
        .unwrap();
    assert_eq!(created_net["target"], "/v1/sandboxes/networks");
    assert!(created_net["idempotencyKey"].is_string());
}

#[tokio::test]
async fn deployment_and_volume_storage_specs_round_trip_over_http() {
    let long_cmek_uri = "kms://tenants/org-prod-01/locations/us-central1/keyRings/inference-model-weights-keyring-primary/cryptoKeys/deployment-cmek-key-v1/cryptoKeyVersions/42";
    assert!(long_cmek_uri.len() > 128);
    let lora_ref =
        "org/domain-lora@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    let (base_url, calls) = spawn_router_server(Arc::new(move |call| {
        let path = call.target.split('?').next().unwrap_or(&call.target);
        let req_json: serde_json::Value = if call.body.is_empty() {
            json!({})
        } else {
            serde_json::from_slice(&call.body).unwrap()
        };
        match (call.method.as_str(), path) {
            ("POST", "/v1/deployments") => {
                let resp = json!({
                    "id": "dep_storage_1",
                    "tenantId": "org_1",
                    "name": req_json["name"],
                    "modelId": req_json["modelId"],
                    "tier": req_json["tier"],
                    "status": "running",
                    "gpuCount": req_json["gpuCount"],
                    "tensorParallelSize": req_json["tensorParallelSize"],
                    "maxModelLen": req_json["maxModelLen"],
                    "minReplicas": req_json["minReplicas"],
                    "maxReplicas": req_json["maxReplicas"],
                    "storage": req_json["storage"],
                    "alias": "dep-storage-1",
                    "desiredGeneration": 1,
                    "createdAt": "2026-12-30T00:00:00Z",
                    "updatedAt": "2026-12-30T00:00:00Z",
                });
                (
                    200,
                    "application/json",
                    vec![],
                    serde_json::to_vec(&resp).unwrap(),
                )
            }
            ("PATCH", "/v1/deployments/dep_storage_1") => {
                let resp = json!({
                    "id": "dep_storage_1",
                    "tenantId": "org_1",
                    "name": "storage-dep",
                    "modelId": "open/qwen3.8-flash",
                    "tier": "dedicated",
                    "status": "running",
                    "gpuCount": 4,
                    "tensorParallelSize": 4,
                    "maxModelLen": req_json["maxModelLen"],
                    "minReplicas": req_json["minReplicas"],
                    "maxReplicas": req_json["maxReplicas"],
                    "storage": req_json["storage"],
                    "alias": "dep-storage-1",
                    "desiredGeneration": 2,
                    "createdAt": "2026-12-30T00:00:00Z",
                    "updatedAt": "2026-12-30T00:05:00Z",
                });
                (
                    200,
                    "application/json",
                    vec![],
                    serde_json::to_vec(&resp).unwrap(),
                )
            }
            ("POST", "/v1/volumes") => {
                let resp = json!({
                    "id": "vol_storage_1",
                    "tenantId": "org_1",
                    "name": req_json["name"],
                    "sizeGib": req_json["sizeGib"],
                    "storageTierGroup": req_json["storageTierGroup"],
                    "storageTier": req_json["storageTier"],
                    "region": "us-central1",
                    "monthlyRateUsdPerGib": 0.30,
                    "status": "ready",
                    "createdAt": "2026-12-30T00:00:00Z",
                });
                (
                    200,
                    "application/json",
                    vec![],
                    serde_json::to_vec(&resp).unwrap(),
                )
            }
            _ => (200, "application/json", vec![], b"{}".to_vec()),
        }
    }))
    .await;

    let client = ForwardClient::new(ForwardClientConfig {
        api_base_url: base_url.clone(),
        grid_base_url: base_url.clone(),
        auth_url: base_url,
        auth: AuthMode::ApiKey("fwk_test_storage_12345678".to_string()),
        ..Default::default()
    })
    .unwrap();

    let storage = ModelStorageSpec {
        weight_cache_tier: WeightCacheTier::Extreme,
        kv_offload_tier: KvOffloadTier::Extreme,
        lora_adapter_ref: Some(lora_ref.to_string()),
        cmek_key_uri: Some(long_cmek_uri.to_string()),
    };

    let created = client
        .create_deployment(
            &CreateDeploymentRequest {
                name: "storage-dep".to_string(),
                model_id: "open/qwen3.8-flash".to_string(),
                tier: "dedicated".to_string(),
                gpu_count: Some(4),
                tensor_parallel_size: Some(4),
                max_model_len: Some(65536),
                min_replicas: Some(1),
                max_replicas: Some(6),
                storage: Some(storage.clone()),
                ..Default::default()
            },
            Some("idem-dep-storage-1".to_string()),
        )
        .await
        .unwrap();
    assert_eq!(created.max_model_len, Some(65536));
    assert_eq!(created.min_replicas, Some(1));
    assert_eq!(created.max_replicas, Some(6));
    assert_eq!(created.storage, Some(storage));

    let updated_storage = ModelStorageSpec {
        weight_cache_tier: WeightCacheTier::Performance,
        kv_offload_tier: KvOffloadTier::None,
        lora_adapter_ref: Some(lora_ref.to_string()),
        cmek_key_uri: None,
    };
    let updated = client
        .update_deployment(
            "dep_storage_1",
            &UpdateDeploymentRequest {
                max_model_len: Some(131072),
                min_replicas: Some(2),
                max_replicas: Some(10),
                storage: Some(updated_storage.clone()),
                ..Default::default()
            },
            Some("\"etag-1\"".to_string()),
        )
        .await
        .unwrap();
    assert_eq!(updated.max_model_len, Some(131072));
    assert_eq!(updated.min_replicas, Some(2));
    assert_eq!(updated.max_replicas, Some(10));
    assert_eq!(updated.storage, Some(updated_storage));

    let vol_req = CreateVolumeRequest {
        name: "fast-checkpoints".to_string(),
        size_gib: Some(1024),
        storage_tier_group: Some(VolumeStorageTierGroup::Extreme),
        storage_tier: Some(VolumeStorageTier::SharedFastPosix),
        region: Some("us-central1".to_string()),
        gpu_family: None,
    };
    let vol_raw = client
        .create_volume(&serde_json::to_value(&vol_req).unwrap())
        .await
        .unwrap();
    let vol_rec: TrainingVolumeRecord = serde_json::from_value(vol_raw).unwrap();
    assert_eq!(
        vol_rec.storage_tier_group,
        Some(VolumeStorageTierGroup::Extreme)
    );
    assert_eq!(
        vol_rec.storage_tier,
        Some(VolumeStorageTier::SharedFastPosix)
    );

    assert_eq!(calls.lock().unwrap().len(), 3);
}

#[tokio::test]
async fn elastic_yield_scheduled_windows_and_kill_switch_wire_contracts() {
    let responder: MockResponder =
        Arc::new(|call| match (call.method.as_str(), call.target.as_str()) {
            ("GET", "/v1/exchange/elastic-yield/clusters/clu_p0a_1/windows") => (
                200,
                "application/json",
                vec![],
                serde_json::to_vec(&json!({
                    "windows": [{
                        "windowId": "win_01",
                        "clusterId": "clu_p0a_1",
                        "tenantId": "org_owner_1",
                        "clusterTier": "p0a_dedicated",
                        "startAt": "2026-12-31T22:00:00Z",
                        "endAt": "2027-01-01T06:00:00Z",
                        "preReturnDrainAt": "2027-01-01T05:00:00Z",
                        "gpuCount": 8,
                        "skuId": "b200",
                        "status": "scheduled",
                        "createdAt": "2026-12-31T18:00:00Z",
                        "updatedAt": "2026-12-31T18:00:00Z"
                    }]
                }))
                .unwrap(),
            ),
            ("POST", "/v1/exchange/elastic-yield/clusters/clu_p0a_1/windows") => (
                200,
                "application/json",
                vec![],
                serde_json::to_vec(&json!({
                    "windowId": "win_02",
                    "clusterId": "clu_p0a_1",
                    "tenantId": "org_owner_1",
                    "clusterTier": "p0a_dedicated",
                    "startAt": "2026-12-31T22:00:00Z",
                    "endAt": "2027-01-01T06:00:00Z",
                    "preReturnDrainAt": "2027-01-01T05:00:00Z",
                    "gpuCount": 16,
                    "skuId": "b200",
                    "status": "scheduled",
                    "createdAt": "2026-12-31T18:05:00Z",
                    "updatedAt": "2026-12-31T18:05:00Z"
                }))
                .unwrap(),
            ),
            ("DELETE", "/v1/exchange/elastic-yield/clusters/clu_p0a_1/windows/win_02") => (
                200,
                "application/json",
                vec![],
                serde_json::to_vec(&json!({
                    "windowId": "win_02",
                    "clusterId": "clu_p0a_1",
                    "status": "cancelled"
                }))
                .unwrap(),
            ),
            ("POST", "/v1/exchange/elastic-yield/clusters/clu_p0a_1/kill-switch") => (
                200,
                "application/json",
                vec![],
                serde_json::to_vec(&json!({
                    "clusterId": "clu_p0a_1",
                    "tenantId": "org_owner_1",
                    "elasticYieldDisabled": true,
                    "lendingLimitSetTo": 0,
                    "cancelledWindowIds": ["win_01"],
                    "killSwitchActivatedAt": "2026-12-31T18:10:00Z"
                }))
                .unwrap(),
            ),
            _ => (
                404,
                "application/json",
                vec![],
                serde_json::to_vec(
                    &json!({"error": {"code": "NOT_FOUND", "message": "unexpected"}}),
                )
                .unwrap(),
            ),
        });

    let (grid_url, calls) = spawn_router_server(responder).await;
    let client = ForwardClient::new(ForwardClientConfig {
        api_base_url: "http://127.0.0.1:9".to_string(),
        grid_base_url: grid_url.clone(),
        auth_url: grid_url,
        auth: AuthMode::ApiKey("fwk_yield_sdk_test".to_string()),
        ..Default::default()
    })
    .unwrap();

    let listed = client
        .list_elastic_yield_scheduled_windows("clu_p0a_1")
        .await
        .unwrap();
    assert_eq!(listed["windows"][0]["windowId"], "win_01");

    let create_payload = json!({
        "startAt": "2026-12-31T22:00:00Z",
        "endAt": "2027-01-01T06:00:00Z",
        "gpuCount": 16,
        "skuId": "b200"
    });
    let created = client
        .create_elastic_yield_scheduled_window("clu_p0a_1", &create_payload, Some("idem-win-sdk-1"))
        .await
        .unwrap();
    assert_eq!(created["windowId"], "win_02");

    let cancelled = client
        .cancel_elastic_yield_scheduled_window("clu_p0a_1", "win_02")
        .await
        .unwrap();
    assert_eq!(cancelled["status"], "cancelled");

    let ks_empty = client
        .trigger_elastic_yield_cluster_kill_switch("clu_p0a_1", None, Some("idem-ks-sdk-1"))
        .await
        .unwrap();
    assert_eq!(ks_empty["elasticYieldDisabled"], true);

    let ks_reason = client
        .trigger_elastic_yield_cluster_kill_switch(
            "clu_p0a_1",
            Some(&json!({"reason": "owner job priority"})),
            Some("idem-ks-sdk-2"),
        )
        .await
        .unwrap();
    assert_eq!(ks_reason["lendingLimitSetTo"], 0);

    // Path traversal segments must fail closed without touching the network.
    assert!(
        client
            .list_elastic_yield_scheduled_windows("../escape")
            .await
            .is_err()
    );
    assert!(
        client
            .cancel_elastic_yield_scheduled_window("clu_p0a_1", "../escape")
            .await
            .is_err()
    );
    assert!(
        client
            .trigger_elastic_yield_cluster_kill_switch("clu/bad", None, None)
            .await
            .is_err()
    );

    let recorded = calls.lock().unwrap();
    assert_eq!(recorded.len(), 5);
    assert_eq!(
        recorded[0].headers.get("authorization").map(String::as_str),
        Some("Bearer fwk_yield_sdk_test")
    );
    assert_eq!(
        recorded[1]
            .headers
            .get("idempotency-key")
            .map(String::as_str),
        Some("idem-win-sdk-1")
    );
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&recorded[1].body).unwrap(),
        create_payload
    );
    assert_eq!(
        recorded[3]
            .headers
            .get("idempotency-key")
            .map(String::as_str),
        Some("idem-ks-sdk-1")
    );
    assert_eq!(
        recorded[3]
            .headers
            .get("content-length")
            .map(String::as_str),
        Some("0")
    );
    assert!(recorded[3].body.is_empty());
    assert_eq!(
        recorded[4]
            .headers
            .get("idempotency-key")
            .map(String::as_str),
        Some("idem-ks-sdk-2")
    );
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&recorded[4].body).unwrap(),
        json!({"reason": "owner job priority"})
    );
}
