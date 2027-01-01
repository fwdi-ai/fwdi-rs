//! Typed access to the Forward Intelligence SDK and model catalog.
//!
//! ```no_run
//! use fwdi::{ForwardClient, ClientError, list_models};
//!
//! async fn model_ids(client: &ForwardClient) -> Result<Vec<String>, ClientError> {
//!     let models = list_models(client).await?;
//!     Ok(models.into_iter().map(|model| model.id).collect())
//! }
//! ```

pub use fwdi_client::{
    AuthMode, BootProfileSpec, BuildLogEvent, BuildLogStream, BuildSecretSpec,
    ChatCompletionChoiceDelta, ChatCompletionChunk, ChatCompletionStream, ChatDeltaMessage,
    CliExitCode, ClientError, ClusterAuditLogsQuery, CompressionProfile, ConvertImageRequest,
    ConvertImageResponse, CreateBatchRequest, CreateDeploymentRequest, CreateFederationRuleRequest,
    CreateImageBuildRequest, CreateImageBuildResponse, CreateKeyRequest,
    CreateServiceAccountCredentialRequest, CreateServiceAccountRequest, CreateVolumeRequest,
    CuratedBaseImage, CuratedBaseImageListResponse, DEFAULT_API_BASE_URL, DEFAULT_AUTH_URL,
    DEFAULT_GRID_BASE_URL, DEFAULT_K8S_SA_TOKEN_PATH, DelegateAgentRunRequest, DeleteImageResponse,
    DeploymentListResponse, DeploymentRecord, DynamicClientRegistrationResponse,
    EndpointProbeReport, EndpointProbeResult, EstimateAgentRunRequest, ExternalWeightModelSpec,
    FastImageListResponse, FastImagePolicy, FastImageRecord, ForkSandboxRequest, ForwardApiError,
    ForwardClient, ForwardClientConfig, ImageBuildRecord, ImagesResource, KvOffloadTier,
    ListImagesQuery, ModelStorageSpec, OAuthTokenResponse, OidcProvider, PkcePair,
    PrewarmReadinessProbeSpec, PrewarmSnapshotStatus, PrewarmSpec, RegionalRafsStatus,
    ReplicateImageRequest, ReplicateImageResponse, RequestOptions, RotateKeyResult, SseEvent,
    SseParser, StartImageBuildRequest, TrainingVolumeRecord, UpdateDeploymentRequest,
    UpdateServiceAccountRequest, VolumeStorageTier, VolumeStorageTierGroup, WeightCacheTier,
    WeightPreloadMode, build_localhost_redirect_uri, build_oauth_authorize_url,
    compute_pkce_s256_challenge, exchange_oauth_authorization_code, generate_oauth_state,
    generate_pkce_s256, mask_secret, redact_secrets, register_oauth_client, validate_cidr,
    validate_cidr_allowlist, validate_compute_pod_create_allowlists,
    validate_compute_pod_tunnel_allowlists,
};
use serde::Deserialize;

/// A model visible to the authenticated principal.
#[derive(Debug, Deserialize, PartialEq, Eq)]
pub struct Model {
    pub id: String,
    pub owned_by: Option<String>,
}

#[derive(Deserialize)]
struct Catalog {
    data: Vec<Model>,
}

/// Fetch the model catalog in API order. Invalid responses propagate as JSON errors.
pub async fn list_models(client: &ForwardClient) -> Result<Vec<Model>, ClientError> {
    let catalog: Catalog = serde_json::from_value(client.list_models().await?)?;
    Ok(catalog.data)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn catalog_preserves_order_and_accepts_additive_fields() {
        let response: Catalog = serde_json::from_value(json!({
            "data": [{"id": "b", "object": "model"}, {"id": "a", "owned_by": "example"}]
        }))
        .unwrap();
        assert_eq!(response.data[0].id, "b");
        assert_eq!(response.data[0].owned_by, None);
        assert_eq!(response.data[1].owned_by.as_deref(), Some("example"));
    }

    #[test]
    fn missing_data_or_model_id_is_an_error() {
        for invalid in [json!({}), json!({"data": [{}]})] {
            assert!(serde_json::from_value::<Catalog>(invalid).is_err());
        }
    }

    #[test]
    fn facade_reexports_deployment_and_volume_storage_types() {
        let storage = ModelStorageSpec {
            weight_cache_tier: WeightCacheTier::Performance,
            kv_offload_tier: KvOffloadTier::Extreme,
            lora_adapter_ref: None,
            cmek_key_uri: None,
        };
        assert_eq!(storage.weight_cache_tier.as_str(), "performance");
        assert_eq!(storage.kv_offload_tier.as_str(), "extreme");

        let vol = CreateVolumeRequest {
            name: "datasets".to_string(),
            size_gib: Some(250),
            storage_tier_group: Some(VolumeStorageTierGroup::Standard),
            storage_tier: Some(VolumeStorageTier::RegionalObjectRwx),
            ..Default::default()
        };
        assert_eq!(
            vol.storage_tier.unwrap().tier_group(),
            VolumeStorageTierGroup::Standard
        );

        assert_eq!(CompressionProfile::FastBoot.as_str(), "fast_boot");
        assert_eq!(FastImagePolicy::Require.as_str(), "require");
        assert_eq!(
            WeightPreloadMode::GpuHbmParallel.as_str(),
            "gpu_hbm_parallel"
        );
        let build_req = CreateImageBuildRequest {
            dockerfile: "Dockerfile".to_string(),
            dockerfile_sha256: "a".repeat(64),
            context_sha256: "b".repeat(64),
            ..Default::default()
        };
        assert_eq!(build_req.compression_profile, CompressionProfile::FastBoot);
    }
}
