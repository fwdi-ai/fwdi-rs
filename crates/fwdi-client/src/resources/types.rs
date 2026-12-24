use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Request body for creating a scoped organization service account (`POST /v1/organizations/{org}/service-accounts`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreateServiceAccountRequest {
    pub name: String,
    pub owner_contact: String,
    pub scopes: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(default)]
    pub issue_initial_credential: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub credential_name: Option<String>,
    #[serde(default = "default_expires_in_days")]
    pub expires_in_days: u32,
}

fn default_expires_in_days() -> u32 {
    90
}

/// Request body for updating a service account (`PATCH /v1/organizations/{org}/service-accounts/{id}`).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct UpdateServiceAccountRequest {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub owner_contact: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub scopes: Option<Vec<String>>,
}

/// Request body for minting a service-account client secret (`POST .../credentials`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreateServiceAccountCredentialRequest {
    pub name: String,
    #[serde(default = "default_expires_in_days")]
    pub expires_in_days: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub revoke_credential_id: Option<String>,
}

impl Default for CreateServiceAccountCredentialRequest {
    fn default() -> Self {
        Self {
            name: "primary".to_string(),
            expires_in_days: 90,
            revoke_credential_id: None,
        }
    }
}

/// Request body for adding an OIDC federation rule (`POST .../federation-rules`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreateFederationRuleRequest {
    pub name: String,
    pub provider: String,
    pub issuer: String,
    pub audience: String,
    pub subject_match: serde_json::Value,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pinned_jwks_json: Option<serde_json::Value>,
}

/// Request body for creating a file-backed batch job (`POST /v1/batches`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreateBatchRequest {
    pub input_file_id: String,
    pub endpoint: String,
    pub completion_window: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub metadata: Option<BTreeMap<String, serde_json::Value>>,
}

impl CreateBatchRequest {
    pub fn new(input_file_id: impl Into<String>) -> Self {
        Self {
            input_file_id: input_file_id.into(),
            endpoint: "/v1/chat/completions".to_string(),
            completion_window: "24h".to_string(),
            metadata: None,
        }
    }
}

/// Request body for estimating an agent run (`POST /v1/agent/estimate`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EstimateAgentRunRequest {
    pub goal: String,
    #[serde(default)]
    pub tools: Vec<String>,
    #[serde(default = "default_tier_policy")]
    pub tier_policy: String,
    #[serde(default)]
    pub history_length: u32,
}

fn default_tier_policy() -> String {
    "flash_first".to_string()
}

/// Request body for delegating an agent run (`POST /v1/agent/delegate`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DelegateAgentRunRequest {
    pub goal: String,
    #[serde(default = "default_agent_id")]
    pub agent_id: String,
    #[serde(default)]
    pub tools: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub budget: Option<serde_json::Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_acu: Option<f64>,
    #[serde(default = "default_grounding")]
    pub grounding: String,
    #[serde(default = "default_latency_class")]
    pub latency_class: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub context: Option<serde_json::Value>,
}

fn default_agent_id() -> String {
    "forward_triage".to_string()
}

fn default_grounding() -> String {
    "strict".to_string()
}

fn default_latency_class() -> String {
    "standard".to_string()
}

/// Request body for creating a scoped workspace API key (`POST /v1/keys`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreateKeyRequest {
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub purpose: Option<String>,
}

/// Result of a safe 3-step API key rotation (`create -> verify -> revoke`).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RotateKeyResult {
    pub status: String,
    pub new_key_id: String,
    pub new_key_masked: String,
    #[serde(skip_serializing)]
    pub new_secret: String,
    pub old_key_id: String,
    pub old_key_revoked: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub verification: Option<serde_json::Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub verification_error: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub revoke_receipt: Option<serde_json::Value>,
}

/// Optional filter query for Kubernetes cluster audit log events (`GET /v1/clusters/{id}/audit-logs/events`).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ClusterAuditLogsQuery {
    pub verb: Option<String>,
    pub namespace: Option<String>,
    pub resource: Option<String>,
    pub user: Option<String>,
    pub min_status_code: Option<u16>,
    pub since: Option<String>,
    pub until: Option<String>,
    pub limit: Option<u32>,
}

/// Request body for forking a sandbox (`POST /v1/sandboxes/{id}/fork`).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ForkSandboxRequest {
    pub count: u32,
    pub with_memory: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub prefix: Option<String>,
}

impl Default for ForkSandboxRequest {
    fn default() -> Self {
        Self {
            count: 1,
            with_memory: true,
            name: None,
            prefix: None,
        }
    }
}

/// Reachability and latency measurement for one Forward Intelligence endpoint.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EndpointProbeResult {
    pub name: String,
    pub url: String,
    pub reachable: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub http_status: Option<u16>,
    pub latency_ms: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// Aggregate endpoint health report across `auth`, `grid`, and `api` hosts.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EndpointProbeReport {
    pub all_reachable: bool,
    pub probes: Vec<EndpointProbeResult>,
}
