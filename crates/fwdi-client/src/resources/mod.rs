pub mod ai;
pub mod clusters_ext;
pub mod identity;
pub mod infra;
pub mod platform;
pub mod types;

pub use types::{
    ClusterAuditLogsQuery, CreateBatchRequest, CreateFederationRuleRequest, CreateKeyRequest,
    CreateServiceAccountCredentialRequest, CreateServiceAccountRequest, DelegateAgentRunRequest,
    EndpointProbeReport, EndpointProbeResult, EstimateAgentRunRequest, ForkSandboxRequest,
    RotateKeyResult, UpdateServiceAccountRequest,
};

use crate::error::ClientError;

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
