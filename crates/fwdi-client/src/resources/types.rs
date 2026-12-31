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

/// Vendor-neutral 3-tier storage group for persistent training and workspace volumes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VolumeStorageTierGroup {
    #[default]
    Standard,
    Performance,
    Extreme,
}

impl VolumeStorageTierGroup {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Standard => "standard",
            Self::Performance => "performance",
            Self::Extreme => "extreme",
        }
    }
}

impl std::fmt::Display for VolumeStorageTierGroup {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Canonical persistent volume storage tier values.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VolumeStorageTier {
    #[default]
    RegionalHnsLake,
    ZonalRapid,
    RegionalObjectRwx,
    BlockRwo,
    SharedFastPosix,
}

impl VolumeStorageTier {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::RegionalHnsLake => "regional_hns_lake",
            Self::ZonalRapid => "zonal_rapid",
            Self::RegionalObjectRwx => "regional_object_rwx",
            Self::BlockRwo => "block_rwo",
            Self::SharedFastPosix => "shared_fast_posix",
        }
    }

    /// Return the vendor-neutral 3-tier group corresponding to this canonical storage tier.
    pub const fn tier_group(self) -> VolumeStorageTierGroup {
        match self {
            Self::RegionalHnsLake | Self::RegionalObjectRwx => VolumeStorageTierGroup::Standard,
            Self::BlockRwo | Self::ZonalRapid => VolumeStorageTierGroup::Performance,
            Self::SharedFastPosix => VolumeStorageTierGroup::Extreme,
        }
    }
}

impl std::fmt::Display for VolumeStorageTier {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Request body for creating a persistent training or workspace volume (`POST /v1/volumes`).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CreateVolumeRequest {
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub size_gib: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub storage_tier_group: Option<VolumeStorageTierGroup>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub storage_tier: Option<VolumeStorageTier>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub region: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gpu_family: Option<String>,
}

/// Persistent training or workspace volume record returned by `GET/POST /v1/volumes`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TrainingVolumeRecord {
    pub id: String,
    #[serde(default)]
    pub tenant_id: String,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub size_gib: u64,
    #[serde(default)]
    pub used_gib: f64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub storage_tier_group: Option<VolumeStorageTierGroup>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub storage_tier: Option<VolumeStorageTier>,
    #[serde(default)]
    pub region: String,
    #[serde(default)]
    pub monthly_rate_usd_per_gib: f64,
    #[serde(default)]
    pub fixed_floor_usd: f64,
    #[serde(default)]
    pub kms_dsse_signed: bool,
    #[serde(default)]
    pub status: String,
    #[serde(default)]
    pub created_at: String,
    #[serde(flatten)]
    pub extra: BTreeMap<String, serde_json::Value>,
}

#[cfg(test)]
mod volume_storage_tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn volume_storage_tier_groups_and_canonical_tiers_round_trip() {
        for (raw, expected) in [
            ("standard", VolumeStorageTierGroup::Standard),
            ("performance", VolumeStorageTierGroup::Performance),
            ("extreme", VolumeStorageTierGroup::Extreme),
        ] {
            let parsed: VolumeStorageTierGroup = serde_json::from_value(json!(raw)).unwrap();
            assert_eq!(parsed, expected);
            assert_eq!(parsed.to_string(), raw);
            assert_eq!(serde_json::to_value(parsed).unwrap(), json!(raw));
        }

        for (raw, expected, expected_group) in [
            (
                "block_rwo",
                VolumeStorageTier::BlockRwo,
                VolumeStorageTierGroup::Performance,
            ),
            (
                "shared_fast_posix",
                VolumeStorageTier::SharedFastPosix,
                VolumeStorageTierGroup::Extreme,
            ),
            (
                "regional_object_rwx",
                VolumeStorageTier::RegionalObjectRwx,
                VolumeStorageTierGroup::Standard,
            ),
            (
                "regional_hns_lake",
                VolumeStorageTier::RegionalHnsLake,
                VolumeStorageTierGroup::Standard,
            ),
            (
                "zonal_rapid",
                VolumeStorageTier::ZonalRapid,
                VolumeStorageTierGroup::Performance,
            ),
        ] {
            let parsed: VolumeStorageTier = serde_json::from_value(json!(raw)).unwrap();
            assert_eq!(parsed, expected);
            assert_eq!(parsed.tier_group(), expected_group);
            assert_eq!(parsed.to_string(), raw);
            assert_eq!(serde_json::to_value(parsed).unwrap(), json!(raw));
        }

        assert!(serde_json::from_value::<VolumeStorageTierGroup>(json!("invalid")).is_err());
        assert!(serde_json::from_value::<VolumeStorageTier>(json!("invalid")).is_err());
    }

    #[test]
    fn create_volume_request_and_training_volume_record_round_trip() {
        let req = CreateVolumeRequest {
            name: "checkpoints".to_string(),
            size_gib: Some(500),
            storage_tier_group: Some(VolumeStorageTierGroup::Extreme),
            storage_tier: Some(VolumeStorageTier::SharedFastPosix),
            region: Some("us-central1".to_string()),
            gpu_family: None,
        };
        let req_json = serde_json::to_value(&req).unwrap();
        assert_eq!(req_json["storageTierGroup"], "extreme");
        assert_eq!(req_json["storageTier"], "shared_fast_posix");
        assert!(req_json.get("gpuFamily").is_none());
        let decoded_req: CreateVolumeRequest = serde_json::from_value(req_json).unwrap();
        assert_eq!(decoded_req, req);

        let record_payload = json!({
            "id": "vol_123",
            "tenantId": "org_1",
            "name": "checkpoints",
            "sizeGib": 500,
            "usedGib": 12.5,
            "storageTierGroup": "performance",
            "storageTier": "block_rwo",
            "region": "us-central1",
            "monthlyRateUsdPerGib": 0.15,
            "fixedFloorUsd": 0.0,
            "kmsDsseSigned": true,
            "status": "ready",
            "createdAt": "2026-12-30T00:00:00Z"
        });
        let rec: TrainingVolumeRecord = serde_json::from_value(record_payload).unwrap();
        assert_eq!(
            rec.storage_tier_group,
            Some(VolumeStorageTierGroup::Performance)
        );
        assert_eq!(rec.storage_tier, Some(VolumeStorageTier::BlockRwo));
        assert!(!rec.extra.contains_key("storageTierGroup"));
        assert!(!rec.extra.contains_key("storageTier"));

        let rec_rt: TrainingVolumeRecord =
            serde_json::from_str(&serde_json::to_string(&rec).unwrap()).unwrap();
        assert_eq!(rec_rt, rec);

        // Deserializes cleanly when legacy storageTier is null and only storageTierGroup is set
        let group_only: TrainingVolumeRecord = serde_json::from_value(json!({
            "id": "vol_456",
            "tenantId": "org_1",
            "name": "lake",
            "sizeGib": 200,
            "storageTierGroup": "standard",
            "storageTier": null,
            "createdAt": "2026-12-30T00:00:00Z"
        }))
        .unwrap();
        assert_eq!(
            group_only.storage_tier_group,
            Some(VolumeStorageTierGroup::Standard)
        );
        assert_eq!(group_only.storage_tier, None);
    }
}
