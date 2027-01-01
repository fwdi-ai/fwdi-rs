pub mod ai;
pub mod clusters_ext;
pub mod identity;
pub mod images;
pub mod infra;
pub mod platform;
pub mod types;

pub use images::{
    BootProfileSpec, BuildLogEvent, BuildLogStream, BuildSecretSpec, CompressionProfile,
    ConvertImageRequest, ConvertImageResponse, CreateImageBuildRequest, CreateImageBuildResponse,
    CuratedBaseImage, CuratedBaseImageListResponse, DeleteImageResponse, ExternalWeightModelSpec,
    FastImageListResponse, FastImagePolicy, FastImageRecord, ImageBuildRecord, ImagesResource,
    ListImagesQuery, PrewarmReadinessProbeSpec, PrewarmSnapshotStatus, PrewarmSpec,
    RegionalRafsStatus, ReplicateImageRequest, ReplicateImageResponse, StartImageBuildRequest,
    WeightPreloadMode,
};
pub use types::{
    ClusterAuditLogsQuery, CreateBatchRequest, CreateFederationRuleRequest, CreateKeyRequest,
    CreateServiceAccountCredentialRequest, CreateServiceAccountRequest, CreateVolumeRequest,
    DelegateAgentRunRequest, EndpointProbeReport, EndpointProbeResult, EstimateAgentRunRequest,
    ForkSandboxRequest, RotateKeyResult, TrainingVolumeRecord, UpdateServiceAccountRequest,
    VolumeStorageTier, VolumeStorageTierGroup,
};

use crate::error::ClientError;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::str::FromStr;

const MAX_CIDR_ALLOWLIST_ENTRIES: usize = 64;

/// Validate and normalize a single IPv4 or IPv6 CIDR block (e.g. `203.0.113.7/32` or `2001:db8::1/128`).
pub fn validate_cidr(raw: &str) -> Result<String, ClientError> {
    let cleaned = raw.trim();
    if cleaned.is_empty() {
        return Err(ClientError::Config(
            "CIDR entry must be a non-empty IPv4 or IPv6 CIDR block".to_string(),
        ));
    }
    let Some((addr_raw, prefix_raw)) = cleaned.split_once('/') else {
        return Err(ClientError::Config(format!(
            "Invalid CIDR {raw:?}: expected '<ip>/<prefix>' (for example '203.0.113.7/32')"
        )));
    };
    if prefix_raw.contains('/')
        || prefix_raw.is_empty()
        || prefix_raw.len() > 3
        || !prefix_raw.bytes().all(|b| b.is_ascii_digit())
        || (prefix_raw.len() > 1 && prefix_raw.starts_with('0'))
    {
        return Err(ClientError::Config(format!(
            "Invalid CIDR prefix in {raw:?}"
        )));
    }
    let prefix: u8 = prefix_raw
        .parse()
        .map_err(|_| ClientError::Config(format!("Invalid CIDR prefix in {raw:?}")))?;
    let addr = IpAddr::from_str(addr_raw)
        .map_err(|_| ClientError::Config(format!("Invalid IP address in CIDR {raw:?}")))?;
    match addr {
        IpAddr::V4(v4) => {
            if prefix > 32 {
                return Err(ClientError::Config(format!(
                    "Invalid IPv4 CIDR prefix /{prefix} in {raw:?} (expected 0..=32)"
                )));
            }
            let mask = if prefix == 0 {
                0u32
            } else {
                u32::MAX << (32 - prefix)
            };
            let net = Ipv4Addr::from(u32::from(v4) & mask);
            Ok(format!("{net}/{prefix}"))
        }
        IpAddr::V6(v6) => {
            if prefix > 128 {
                return Err(ClientError::Config(format!(
                    "Invalid IPv6 CIDR prefix /{prefix} in {raw:?} (expected 0..=128)"
                )));
            }
            let mask = if prefix == 0 {
                0u128
            } else {
                u128::MAX << (128 - prefix)
            };
            let net = Ipv6Addr::from(u128::from(v6) & mask);
            Ok(format!("{net}/{prefix}"))
        }
    }
}

/// Validate and normalize a list of IPv4/IPv6 CIDR blocks fail-closed.
pub fn validate_cidr_allowlist(
    raw_cidrs: &[String],
    field_name: &str,
    require_non_empty: bool,
) -> Result<Vec<String>, ClientError> {
    if raw_cidrs.len() > MAX_CIDR_ALLOWLIST_ENTRIES {
        return Err(ClientError::Config(format!(
            "{field_name} accepts at most {MAX_CIDR_ALLOWLIST_ENTRIES} CIDR entries"
        )));
    }
    let mut normalized = Vec::with_capacity(raw_cidrs.len());
    for entry in raw_cidrs {
        let canonical = validate_cidr(entry)
            .map_err(|e| ClientError::Config(format!("Invalid CIDR in {field_name}: {e}")))?;
        if !normalized.contains(&canonical) {
            normalized.push(canonical);
        }
    }
    if require_non_empty && normalized.is_empty() {
        return Err(ClientError::Config(format!(
            "{field_name} must specify at least one valid IPv4 or IPv6 CIDR block (fail-closed)"
        )));
    }
    Ok(normalized)
}

fn extract_json_cidr_array(
    obj: &serde_json::Map<String, serde_json::Value>,
    camel_key: &str,
    snake_key: &str,
    field_name: &str,
) -> Result<Option<Vec<String>>, ClientError> {
    let Some(val) = obj.get(camel_key).or_else(|| obj.get(snake_key)) else {
        return Ok(None);
    };
    if val.is_null() {
        return Ok(None);
    }
    let Some(arr) = val.as_array() else {
        return Err(ClientError::Config(format!(
            "{field_name} must be an array of CIDR strings"
        )));
    };
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        let Some(s) = item.as_str() else {
            return Err(ClientError::Config(format!(
                "{field_name} entries must be CIDR strings"
            )));
        };
        out.push(s.to_string());
    }
    Ok(Some(out))
}

/// Fail-closed client-side CIDR allowlist validation for Compute Pod create payloads (`POST /v1/compute/pods`).
pub fn validate_compute_pod_create_allowlists(body: &serde_json::Value) -> Result<(), ClientError> {
    let Some(obj) = body.as_object() else {
        return Err(ClientError::Config(
            "Compute pod request body must be a JSON object".to_string(),
        ));
    };
    let ssh_flag = obj
        .get("sshEnabled")
        .or_else(|| obj.get("ssh_enabled"))
        .and_then(serde_json::Value::as_bool)
        .unwrap_or(false);
    let has_ssh_key = obj
        .get("sshPublicKey")
        .or_else(|| obj.get("ssh_public_key"))
        .and_then(serde_json::Value::as_str)
        .is_some_and(|s| !s.trim().is_empty());
    let ssh_enabled = ssh_flag || has_ssh_key;

    let ssh_cidrs = extract_json_cidr_array(
        obj,
        "sshAllowedCidrs",
        "ssh_allowed_cidrs",
        "sshAllowedCidrs",
    )?;
    if ssh_enabled {
        let cidrs = ssh_cidrs.unwrap_or_default();
        validate_cidr_allowlist(&cidrs, "sshAllowedCidrs", true)?;
    } else if let Some(cidrs) = ssh_cidrs
        && !cidrs.is_empty()
    {
        validate_cidr_allowlist(&cidrs, "sshAllowedCidrs", false)?;
    }

    if let Some(ports_val) = obj.get("ports")
        && !ports_val.is_null()
    {
        let Some(ports) = ports_val.as_array() else {
            return Err(ClientError::Config(
                "ports must be an array of port specifications".to_string(),
            ));
        };
        for (idx, port_val) in ports.iter().enumerate() {
            let Some(port_obj) = port_val.as_object() else {
                return Err(ClientError::Config(format!(
                    "ports[{idx}] must be a JSON object"
                )));
            };
            let port_label = port_obj
                .get("containerPort")
                .or_else(|| port_obj.get("container_port"))
                .or_else(|| port_obj.get("port"))
                .and_then(serde_json::Value::as_u64)
                .map(|p| p.to_string())
                .unwrap_or_else(|| idx.to_string());
            let field_name = format!("ports[{port_label}].allowedCidrs");
            let protocol = port_obj
                .get("protocol")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("http")
                .trim()
                .to_ascii_lowercase();
            let port_cidrs =
                extract_json_cidr_array(port_obj, "allowedCidrs", "allowed_cidrs", &field_name)?;
            if protocol == "tcp" {
                let cidrs = port_cidrs.unwrap_or_default();
                validate_cidr_allowlist(&cidrs, &field_name, true)?;
            } else if let Some(cidrs) = port_cidrs
                && !cidrs.is_empty()
            {
                validate_cidr_allowlist(&cidrs, &field_name, false)?;
            }
        }
    }

    Ok(())
}

/// Fail-closed client-side CIDR allowlist validation for Compute Pod tunnel creation (`POST /v1/compute/pods/{id}/tunnels`).
pub fn validate_compute_pod_tunnel_allowlists(body: &serde_json::Value) -> Result<(), ClientError> {
    let Some(obj) = body.as_object() else {
        return Err(ClientError::Config(
            "Compute pod tunnel request body must be a JSON object".to_string(),
        ));
    };
    let protocol = obj
        .get("protocol")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("http")
        .trim()
        .to_ascii_lowercase();
    let cidrs = extract_json_cidr_array(obj, "allowedCidrs", "allowed_cidrs", "allowedCidrs")?;
    if protocol == "tcp" {
        let list = cidrs.unwrap_or_default();
        validate_cidr_allowlist(&list, "allowedCidrs", true)?;
    } else if let Some(list) = cidrs
        && !list.is_empty()
    {
        validate_cidr_allowlist(&list, "allowedCidrs", false)?;
    }
    Ok(())
}

/// Fail-closed client-side CIDR validation when `allowedCidrs` / `sshAllowedCidrs` is supplied to an SSH token request.
pub(crate) fn validate_ssh_token_allowlists(
    body: Option<&serde_json::Value>,
) -> Result<(), ClientError> {
    let Some(val) = body else {
        return Ok(());
    };
    let Some(obj) = val.as_object() else {
        return Err(ClientError::Config(
            "SSH token request body must be a JSON object".to_string(),
        ));
    };
    if let Some(cidrs) =
        extract_json_cidr_array(obj, "allowedCidrs", "allowed_cidrs", "allowedCidrs")?
    {
        validate_cidr_allowlist(&cidrs, "allowedCidrs", true)?;
    }
    if let Some(cidrs) = extract_json_cidr_array(
        obj,
        "sshAllowedCidrs",
        "ssh_allowed_cidrs",
        "sshAllowedCidrs",
    )? {
        validate_cidr_allowlist(&cidrs, "sshAllowedCidrs", true)?;
    }
    Ok(())
}

/// Percent-encode a single path segment using RFC 3986 unreserved characters, rejecting traversal.
pub(crate) fn encode_path_segment(value: &str, field_name: &str) -> Result<String, ClientError> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return Err(ClientError::Config(format!(
            "{field_name} must be a non-empty string"
        )));
    }
    if trimmed.contains("..") || trimmed.contains('/') || trimmed.contains('\\') {
        return Err(ClientError::Config(format!(
            "{field_name} contains unsafe path characters"
        )));
    }
    Ok(percent_encode_unreserved(trimmed))
}

/// Percent-encode a slash-separated slug (e.g. template IDs like `org/my-template`).
pub(crate) fn encode_slash_path(value: &str, field_name: &str) -> Result<String, ClientError> {
    let cleaned = value.trim().trim_start_matches('/');
    if cleaned.is_empty() {
        return Err(ClientError::Config(format!(
            "{field_name} must be a non-empty string"
        )));
    }
    let mut encoded_parts = Vec::new();
    for part in cleaned.split('/') {
        if part.is_empty() || part == "." || part == ".." || part.contains('\\') {
            return Err(ClientError::Config(format!(
                "{field_name} contains unsafe path segment"
            )));
        }
        encoded_parts.push(percent_encode_unreserved(part));
    }
    Ok(encoded_parts.join("/"))
}

fn percent_encode_unreserved(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for byte in input.as_bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~') {
            out.push(*byte as char);
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}
