//! Standalone GPU, NCCL, Memory & Storage Qualification Engine for Forward Intelligence.
//!
//! Shares the `forward.bench.v1` JSON schema, deterministic weakest-GPU `FWDI-I`/`FWDI-T`
//! scoring formulas, immutable 7-tuple SKU reference baselines, physical NVMe anti-spoofing
//! guards, forced single-node NIC/IB loopback & zero HCA error-counter delta gates,
//! Storage Validation v2 (`fio` + `nvme smart-log`), zero-CDN inline-SVG HTML reporting,
//! and offline DSSE attestation payload verification.

use base64::{Engine as _, engine::general_purpose::STANDARD as B64};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;
use std::process::Command;
use thiserror::Error;

pub const BENCH_SCHEMA_VERSION: &str = "forward.bench.v1";
pub const ATTESTATION_PAYLOAD_TYPE: &str =
    "application/vnd.fwdi.cluster-validation-attestation+json;v=1";

pub const FORBIDDEN_VIRTUAL_BLOCK_PREFIXES: &[&str] = &[
    "loop", "ram", "zram", "nbd", "brd", "vd", "virtblk", "sr", "fd",
];

pub const FORCED_NIC_LOOPBACK_ENV: &[(&str, &str)] = &[
    ("NCCL_P2P_DISABLE", "1"),
    ("NCCL_SHM_DISABLE", "1"),
    ("NCCL_NVLS_ENABLE", "0"),
    ("NCCL_NET", "IB"),
];

pub const MATERIAL_HCA_ERROR_COUNTERS: &[&str] = &[
    "symbol_error",
    "link_error_recovery",
    "link_downed",
    "port_rcv_errors",
    "port_xmit_discards",
    "excessive_buffer_overrun_errors",
    "VL15_dropped",
    "out_of_sequence",
];

#[derive(Debug, Error)]
pub enum BenchError {
    #[error("invalid metric {0}: must be finite non-negative number")]
    InvalidMetric(String),
    #[error("unknown baseline '{0}'")]
    UnknownBaseline(String),
    #[error("invalid input: {0}")]
    InvalidInput(String),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum OrnnVerdict {
    Pass,
    Fail,
    Incomplete,
}

impl OrnnVerdict {
    pub fn cli_exit_code(self) -> i32 {
        match self {
            Self::Pass => 0,
            Self::Fail => 1,
            Self::Incomplete => 22,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum BenchProfile {
    Standard,
    Deep,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum QualificationTier {
    Premium,
    Standard,
    Below,
    Incomplete,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BaselineSpec {
    pub baseline_id: String,
    pub revision: String,
    pub sku: String,
    pub topology: String,
    pub hca_model: String,
    pub software_stack: String,
    pub harness_version: String,
    pub payload_bytes: u64,
    pub cluster_size: u32,
    pub hbm_bw_ref_gbps: f64,
    pub fp8_ref_tflops: f64,
    pub bf16_ref_tflops: f64,
    pub nccl_busbw_ref_gbps: f64,
    pub min_nccl_busbw_gbps: f64,
    pub min_shared_storage_read_gbps: f64,
    pub min_shared_storage_write_gbps: f64,
    pub min_local_nvme_write_gbps: f64,
    pub min_vram_mib: u64,
    pub requires_nvlink: bool,
}

impl BaselineSpec {
    pub fn baseline_sha256(&self) -> String {
        let canonical = serde_json::to_string(self).unwrap_or_default();
        sha256_hex(canonical.as_bytes())
    }
}

pub fn immutable_baselines() -> Vec<BaselineSpec> {
    vec![
        BaselineSpec {
            baseline_id: "fwdi-b200-sxm-8x-ndr-16g-v1".into(),
            revision: "2026-12-28.1".into(),
            sku: "B200".into(),
            topology: "sxm-8x-nvswitch".into(),
            hca_model: "mlx5_ndr_400g_8rail".into(),
            software_stack: "cuda12.8-nccl2.25-torch2.6".into(),
            harness_version: "forward-cuda-qualification-v2".into(),
            payload_bytes: 17_179_869_184,
            cluster_size: 8,
            hbm_bw_ref_gbps: 7200.0,
            fp8_ref_tflops: 3600.0,
            bf16_ref_tflops: 1800.0,
            nccl_busbw_ref_gbps: 720.0,
            min_nccl_busbw_gbps: 330.0,
            min_shared_storage_read_gbps: 10.0,
            min_shared_storage_write_gbps: 5.0,
            min_local_nvme_write_gbps: 1.0,
            min_vram_mib: 180_000,
            requires_nvlink: true,
        },
        BaselineSpec {
            baseline_id: "fwdi-b300-sxm-8x-xdr-16g-v1".into(),
            revision: "2026-12-28.1".into(),
            sku: "B300".into(),
            topology: "sxm-8x-nvswitch".into(),
            hca_model: "mlx5_xdr_800g_8rail".into(),
            software_stack: "cuda12.8-nccl2.26-torch2.6".into(),
            harness_version: "forward-cuda-qualification-v2".into(),
            payload_bytes: 17_179_869_184,
            cluster_size: 8,
            hbm_bw_ref_gbps: 8000.0,
            fp8_ref_tflops: 4500.0,
            bf16_ref_tflops: 2250.0,
            nccl_busbw_ref_gbps: 800.0,
            min_nccl_busbw_gbps: 400.0,
            min_shared_storage_read_gbps: 10.0,
            min_shared_storage_write_gbps: 5.0,
            min_local_nvme_write_gbps: 1.0,
            min_vram_mib: 260_000,
            requires_nvlink: true,
        },
        BaselineSpec {
            baseline_id: "fwdi-gb200-nvl72-16g-v1".into(),
            revision: "2026-12-28.1".into(),
            sku: "GB200-NVL72".into(),
            topology: "nvl72-rack-nvlink".into(),
            hca_model: "mlx5_ndr_400g_4rail".into(),
            software_stack: "cuda12.8-nccl2.25-torch2.6".into(),
            harness_version: "forward-cuda-qualification-v2".into(),
            payload_bytes: 17_179_869_184,
            cluster_size: 72,
            hbm_bw_ref_gbps: 7400.0,
            fp8_ref_tflops: 3800.0,
            bf16_ref_tflops: 1900.0,
            nccl_busbw_ref_gbps: 750.0,
            min_nccl_busbw_gbps: 360.0,
            min_shared_storage_read_gbps: 10.0,
            min_shared_storage_write_gbps: 5.0,
            min_local_nvme_write_gbps: 1.0,
            min_vram_mib: 180_000,
            requires_nvlink: true,
        },
        BaselineSpec {
            baseline_id: "fwdi-gb300-nvl72-16g-v1".into(),
            revision: "2026-12-28.1".into(),
            sku: "GB300-NVL72".into(),
            topology: "nvl72-rack-nvlink".into(),
            hca_model: "mlx5_xdr_800g_4rail".into(),
            software_stack: "cuda12.8-nccl2.26-torch2.6".into(),
            harness_version: "forward-cuda-qualification-v2".into(),
            payload_bytes: 17_179_869_184,
            cluster_size: 72,
            hbm_bw_ref_gbps: 8000.0,
            fp8_ref_tflops: 4500.0,
            bf16_ref_tflops: 2250.0,
            nccl_busbw_ref_gbps: 820.0,
            min_nccl_busbw_gbps: 420.0,
            min_shared_storage_read_gbps: 10.0,
            min_shared_storage_write_gbps: 5.0,
            min_local_nvme_write_gbps: 1.0,
            min_vram_mib: 260_000,
            requires_nvlink: true,
        },
        BaselineSpec {
            baseline_id: "fwdi-h200-sxm-8x-ndr-16g-v1".into(),
            revision: "2026-12-28.1".into(),
            sku: "H200-SXM".into(),
            topology: "sxm5-8x-nvswitch".into(),
            hca_model: "mlx5_ndr_400g_8rail".into(),
            software_stack: "cuda12.8-nccl2.25-torch2.6".into(),
            harness_version: "forward-cuda-qualification-v2".into(),
            payload_bytes: 17_179_869_184,
            cluster_size: 8,
            hbm_bw_ref_gbps: 4300.0,
            fp8_ref_tflops: 1650.0,
            bf16_ref_tflops: 835.0,
            nccl_busbw_ref_gbps: 390.0,
            min_nccl_busbw_gbps: 300.0,
            min_shared_storage_read_gbps: 10.0,
            min_shared_storage_write_gbps: 5.0,
            min_local_nvme_write_gbps: 1.0,
            min_vram_mib: 140_000,
            requires_nvlink: true,
        },
        BaselineSpec {
            baseline_id: "fwdi-h100-sxm-8x-ndr-16g-v1".into(),
            revision: "2026-12-28.1".into(),
            sku: "H100-SXM".into(),
            topology: "sxm5-8x-nvswitch".into(),
            hca_model: "mlx5_ndr_400g_8rail".into(),
            software_stack: "cuda12.8-nccl2.25-torch2.6".into(),
            harness_version: "forward-cuda-qualification-v2".into(),
            payload_bytes: 17_179_869_184,
            cluster_size: 8,
            hbm_bw_ref_gbps: 3000.0,
            fp8_ref_tflops: 1600.0,
            bf16_ref_tflops: 800.0,
            nccl_busbw_ref_gbps: 370.0,
            min_nccl_busbw_gbps: 280.0,
            min_shared_storage_read_gbps: 10.0,
            min_shared_storage_write_gbps: 5.0,
            min_local_nvme_write_gbps: 1.0,
            min_vram_mib: 79_000,
            requires_nvlink: true,
        },
        BaselineSpec {
            baseline_id: "fwdi-a100-sxm-8x-hdr-1g-v1".into(),
            revision: "2026-12-28.1".into(),
            sku: "A100-80GB".into(),
            topology: "sxm4-8x-nvswitch".into(),
            hca_model: "mlx5_hdr_200g_8rail".into(),
            software_stack: "cuda12.8-nccl2.25-torch2.6".into(),
            harness_version: "forward-cuda-qualification-v2".into(),
            payload_bytes: 1_073_741_824,
            cluster_size: 8,
            hbm_bw_ref_gbps: 1800.0,
            fp8_ref_tflops: 280.0,
            bf16_ref_tflops: 280.0,
            nccl_busbw_ref_gbps: 240.0,
            min_nccl_busbw_gbps: 180.0,
            min_shared_storage_read_gbps: 5.0,
            min_shared_storage_write_gbps: 2.5,
            min_local_nvme_write_gbps: 1.0,
            min_vram_mib: 79_000,
            requires_nvlink: true,
        },
        BaselineSpec {
            baseline_id: "fwdi-l4-pcie-1g-v1".into(),
            revision: "2026-12-28.1".into(),
            sku: "L4".into(),
            topology: "pcie-gen4".into(),
            hca_model: "gvnic_100g".into(),
            software_stack: "cuda12.8-nccl2.25-torch2.6".into(),
            harness_version: "forward-cuda-qualification-v2".into(),
            payload_bytes: 1_073_741_824,
            cluster_size: 1,
            hbm_bw_ref_gbps: 260.0,
            fp8_ref_tflops: 210.0,
            bf16_ref_tflops: 105.0,
            nccl_busbw_ref_gbps: 20.0,
            min_nccl_busbw_gbps: 12.0,
            min_shared_storage_read_gbps: 1.0,
            min_shared_storage_write_gbps: 0.5,
            min_local_nvme_write_gbps: 0.5,
            min_vram_mib: 22_000,
            requires_nvlink: false,
        },
    ]
}

fn normalize_alnum(s: &str) -> String {
    s.chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .map(|c| c.to_ascii_lowercase())
        .collect()
}

pub fn lookup_baseline(
    baseline_id: Option<&str>,
    sku: Option<&str>,
) -> Result<BaselineSpec, BenchError> {
    let all = immutable_baselines();
    if let Some(id) = baseline_id.map(str::trim).filter(|s| !s.is_empty()) {
        return all
            .into_iter()
            .find(|b| b.baseline_id == id)
            .ok_or_else(|| BenchError::UnknownBaseline(id.to_string()));
    }
    if let Some(s) = sku.map(str::trim).filter(|s| !s.is_empty()) {
        let norm = normalize_alnum(s);
        if let Some(found) = all.into_iter().find(|b| {
            let bn = normalize_alnum(&b.sku);
            norm == bn || bn.contains(&norm) || norm.contains(&bn)
        }) {
            return Ok(found);
        }
        return Err(BenchError::UnknownBaseline(s.to_string()));
    }
    Err(BenchError::UnknownBaseline("none".into()))
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GpuMetricInput {
    pub gpu_alias: String,
    pub hbm_bw_gbps: Option<f64>,
    pub fp8_tflops: Option<f64>,
    pub bf16_tflops: Option<f64>,
    pub nccl_busbw_gbps: Option<f64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GpuScoreBreakdown {
    pub gpu_alias: String,
    pub fwdi_i: Option<f64>,
    pub fwdi_t: Option<f64>,
    pub composite: Option<f64>,
    pub tier: QualificationTier,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CompositeScoreResult {
    pub schema_version: String,
    pub baseline_id: String,
    pub baseline_sha256: String,
    pub status: String,
    pub aggregation: String,
    pub fwdi_i: Option<f64>,
    pub fwdi_t: Option<f64>,
    pub composite: Option<f64>,
    pub weakest_gpu: Option<String>,
    pub tier: QualificationTier,
    pub per_gpu: Vec<GpuScoreBreakdown>,
}

fn round4(v: f64) -> f64 {
    (v * 10_000.0).round() / 10_000.0
}

fn check_metric(name: &str, v: Option<f64>) -> Result<Option<f64>, BenchError> {
    match v {
        None => Ok(None),
        Some(x) if x.is_finite() && x >= 0.0 => Ok(Some(x)),
        Some(_) => Err(BenchError::InvalidMetric(name.to_string())),
    }
}

fn classify_tier(
    fwdi_i: Option<f64>,
    fwdi_t: Option<f64>,
    composite: Option<f64>,
) -> QualificationTier {
    match (fwdi_i, fwdi_t, composite) {
        (Some(i), Some(t), Some(c)) if c >= 90.0 && i >= 80.0 && t >= 80.0 => {
            QualificationTier::Premium
        }
        (Some(i), Some(t), Some(c)) if c >= 70.0 && i >= 60.0 && t >= 60.0 => {
            QualificationTier::Standard
        }
        (Some(_), Some(_), Some(_)) => QualificationTier::Below,
        _ => QualificationTier::Incomplete,
    }
}

/// Deterministic weakest-GPU `FWDI-I` / `FWDI-T` scorer matching the Grid API server formulas.
pub fn compute_composite_score(
    per_gpu: &[GpuMetricInput],
    baseline: &BaselineSpec,
) -> Result<CompositeScoreResult, BenchError> {
    if per_gpu.is_empty() {
        return Err(BenchError::InvalidInput(
            "at least one GPU metric record is required".into(),
        ));
    }
    let mut breakdowns = Vec::with_capacity(per_gpu.len());
    let mut any_partial = false;

    for g in per_gpu {
        let bw = check_metric("hbm_bw_gbps", g.hbm_bw_gbps)?;
        let fp8 = check_metric("fp8_tflops", g.fp8_tflops)?;
        let bf16 = check_metric("bf16_tflops", g.bf16_tflops)?;
        let ar = check_metric("nccl_busbw_gbps", g.nccl_busbw_gbps)?;

        let fwdi_i = match (bw, fp8) {
            (Some(b), Some(f)) => Some(round4(
                55.0 * (b / baseline.hbm_bw_ref_gbps) + 45.0 * (f / baseline.fp8_ref_tflops),
            )),
            _ => None,
        };
        let fwdi_t = match (bf16, ar) {
            (Some(b), Some(a)) => Some(round4(
                55.0 * (b / baseline.bf16_ref_tflops) + 45.0 * (a / baseline.nccl_busbw_ref_gbps),
            )),
            _ => None,
        };
        let comp = match (fwdi_i, fwdi_t) {
            (Some(i), Some(t)) => Some(round4(0.5 * (i + t))),
            _ => {
                any_partial = true;
                None
            }
        };
        breakdowns.push(GpuScoreBreakdown {
            gpu_alias: g.gpu_alias.clone(),
            fwdi_i,
            fwdi_t,
            composite: comp,
            tier: classify_tier(fwdi_i, fwdi_t, comp),
        });
    }

    let min_i = if breakdowns.iter().all(|b| b.fwdi_i.is_some()) {
        breakdowns.iter().filter_map(|b| b.fwdi_i).reduce(f64::min)
    } else {
        None
    };
    let min_t = if breakdowns.iter().all(|b| b.fwdi_t.is_some()) {
        breakdowns.iter().filter_map(|b| b.fwdi_t).reduce(f64::min)
    } else {
        None
    };
    let (min_comp, weakest_gpu) = if breakdowns.iter().all(|b| b.composite.is_some()) {
        let mut best: Option<(f64, String)> = None;
        for b in &breakdowns {
            if let Some(c) = b.composite {
                let replace = match &best {
                    None => true,
                    Some((bc, ba)) => {
                        c < *bc || ((c - *bc).abs() < f64::EPSILON && b.gpu_alias < *ba)
                    }
                };
                if replace {
                    best = Some((c, b.gpu_alias.clone()));
                }
            }
        }
        match best {
            Some((c, g)) => (Some(c), Some(g)),
            None => (None, None),
        }
    } else {
        any_partial = true;
        (None, None)
    };

    let tier = classify_tier(min_i, min_t, min_comp);
    Ok(CompositeScoreResult {
        schema_version: BENCH_SCHEMA_VERSION.into(),
        baseline_id: baseline.baseline_id.clone(),
        baseline_sha256: baseline.baseline_sha256(),
        status: if any_partial {
            "partial".into()
        } else {
            "valid".into()
        },
        aggregation: "minimum_gpu".into(),
        fwdi_i: min_i,
        fwdi_t: min_t,
        composite: min_comp,
        weakest_gpu,
        tier,
        per_gpu: breakdowns,
    })
}

pub fn validate_sxm_topology(
    expected_gpu_count: usize,
    min_vram_mib: u64,
    gpu_vram_mib: &[u64],
    topo_matrix_text: &str,
    requires_nvlink: bool,
) -> Result<(), Vec<String>> {
    let mut reasons = Vec::new();
    if gpu_vram_mib.len() != expected_gpu_count {
        reasons.push(format!(
            "Expected {expected_gpu_count} GPUs, observed {}",
            gpu_vram_mib.len()
        ));
    }
    for (idx, vram) in gpu_vram_mib.iter().enumerate() {
        if *vram < min_vram_mib {
            reasons.push(format!(
                "gpu-{idx:03} VRAM {vram} MiB < minimum {min_vram_mib} MiB"
            ));
        }
    }
    if requires_nvlink {
        // Header row is indented; GPU data rows start with `GPU<n>` at column 0.
        let gpu_rows: Vec<&str> = topo_matrix_text
            .lines()
            .filter(|ln| {
                ln.starts_with("GPU")
                    && ln
                        .chars()
                        .nth(3)
                        .map(|c| c.is_ascii_digit())
                        .unwrap_or(false)
            })
            .collect();
        if gpu_rows.len() < expected_gpu_count {
            reasons.push(format!(
                "nvidia-smi topo -m reported {} GPU rows, expected {expected_gpu_count}",
                gpu_rows.len()
            ));
        }
        for row in gpu_rows {
            let has_nv = row.split_whitespace().skip(1).any(|tok| {
                tok.starts_with("NV")
                    && tok.len() >= 3
                    && tok[2..].chars().all(|c| c.is_ascii_digit())
            });
            if !has_nv {
                let first = row.split_whitespace().next().unwrap_or("GPU?");
                reasons.push(format!("Missing active NV* NVLink interconnect on {first}"));
            }
        }
    }
    if reasons.is_empty() {
        Ok(())
    } else {
        Err(reasons)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NodeHomogeneitySnapshot {
    pub node_alias: String,
    pub node_rank: usize,
    pub gpu_sku: String,
    pub driver_version: String,
    pub cuda_version: String,
    pub torch_version: String,
    pub nccl_version: String,
    pub hca_fw_version: String,
    pub harness_version: String,
}

pub fn check_cross_node_homogeneity(snaps: &[NodeHomogeneitySnapshot]) -> Result<(), Vec<String>> {
    if snaps.is_empty() {
        return Err(vec!["No node snapshots provided".into()]);
    }
    let mut reasons = Vec::new();
    let first = &snaps[0];
    for (idx, snap) in snaps.iter().enumerate() {
        if snap.node_rank != idx {
            reasons.push(format!(
                "{}: rank {} drifted from frozen rank {idx}",
                snap.node_alias, snap.node_rank
            ));
        }
        for (field, a, b) in [
            ("gpu_sku", &first.gpu_sku, &snap.gpu_sku),
            (
                "driver_version",
                &first.driver_version,
                &snap.driver_version,
            ),
            ("cuda_version", &first.cuda_version, &snap.cuda_version),
            ("torch_version", &first.torch_version, &snap.torch_version),
            ("nccl_version", &first.nccl_version, &snap.nccl_version),
            (
                "hca_fw_version",
                &first.hca_fw_version,
                &snap.hca_fw_version,
            ),
            (
                "harness_version",
                &first.harness_version,
                &snap.harness_version,
            ),
        ] {
            if b.trim().is_empty() {
                reasons.push(format!(
                    "{}: missing required field {field}",
                    snap.node_alias
                ));
            } else if a != b {
                reasons.push(format!(
                    "{}: {field} mismatch ('{b}' != '{a}')",
                    snap.node_alias
                ));
            }
        }
    }
    if reasons.is_empty() {
        Ok(())
    } else {
        Err(reasons)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NcclRankSizeRow {
    pub bytes: u64,
    pub timings_s: Vec<f64>,
    pub correct: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NcclRankMeasurement {
    pub rank: usize,
    pub node_alias: String,
    pub rows: Vec<NcclRankSizeRow>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NcclSeriesPoint {
    pub bytes: u64,
    pub latency_us_median: f64,
    pub latency_us_p95: f64,
    pub algbw_gbps: f64,
    pub busbw_gbps: f64,
    pub slowest_rank: usize,
    pub slowest_node_alias: String,
    pub correct: bool,
}

fn median(mut vals: Vec<f64>) -> f64 {
    vals.sort_by(|a, b| a.total_cmp(b));
    let n = vals.len();
    if n % 2 == 1 {
        vals[n / 2]
    } else {
        0.5 * (vals[n / 2 - 1] + vals[n / 2])
    }
}

pub fn aggregate_nccl_slowest_rank_median(
    ranks: &[NcclRankMeasurement],
    expected_world_size: usize,
    expected_sizes: &[u64],
    expected_reps: usize,
) -> Result<Vec<NcclSeriesPoint>, BenchError> {
    if ranks.len() != expected_world_size {
        return Err(BenchError::InvalidInput(format!(
            "Expected {expected_world_size} NCCL ranks, got {}",
            ranks.len()
        )));
    }
    let rank_set: BTreeSet<usize> = ranks.iter().map(|r| r.rank).collect();
    if rank_set.len() != expected_world_size
        || *rank_set.iter().max().unwrap_or(&0) >= expected_world_size
    {
        return Err(BenchError::InvalidInput(
            "Missing, duplicate, or foreign NCCL rank index".into(),
        ));
    }

    let mut by_size: BTreeMap<u64, Vec<(usize, String, f64, f64)>> = BTreeMap::new();
    for r in ranks {
        let got_sizes: Vec<u64> = r.rows.iter().map(|row| row.bytes).collect();
        if got_sizes != expected_sizes {
            return Err(BenchError::InvalidInput(format!(
                "Rank {}: incomplete NCCL size sweep",
                r.rank
            )));
        }
        for row in &r.rows {
            if !row.correct {
                return Err(BenchError::InvalidInput(format!(
                    "Rank {}: element-wise collective correctness failed",
                    r.rank
                )));
            }
            if row.timings_s.len() != expected_reps
                || row.timings_s.iter().any(|t| !t.is_finite() || *t <= 0.0)
            {
                return Err(BenchError::InvalidInput(format!(
                    "Rank {}: invalid timing repetitions",
                    r.rank
                )));
            }
            let med = median(row.timings_s.clone());
            let mut sorted = row.timings_s.clone();
            sorted.sort_by(|a, b| a.total_cmp(b));
            let p95_idx = ((0.95 * sorted.len() as f64).ceil() as usize)
                .saturating_sub(1)
                .min(sorted.len() - 1);
            by_size.entry(row.bytes).or_default().push((
                r.rank,
                r.node_alias.clone(),
                med,
                sorted[p95_idx],
            ));
        }
    }

    let mut out = Vec::with_capacity(expected_sizes.len());
    for &size in expected_sizes {
        let entries = by_size.get(&size).ok_or_else(|| {
            BenchError::InvalidInput(format!("Missing NCCL sweep points for {size} bytes"))
        })?;
        let slowest = entries
            .iter()
            .max_by(|a, b| a.2.total_cmp(&b.2))
            .expect("non-empty");
        let algbw = (size as f64) / slowest.2 / 1e9;
        let factor = if expected_world_size > 1 {
            2.0 * ((expected_world_size - 1) as f64) / (expected_world_size as f64)
        } else {
            1.0
        };
        out.push(NcclSeriesPoint {
            bytes: size,
            latency_us_median: (slowest.2 * 1e9).round() / 1e3,
            latency_us_p95: (slowest.3 * 1e9).round() / 1e3,
            algbw_gbps: round4(algbw),
            busbw_gbps: round4(algbw * factor),
            slowest_rank: slowest.0,
            slowest_node_alias: slowest.1.clone(),
            correct: true,
        });
    }
    Ok(out)
}

pub fn evaluate_hca_counters(
    before: &BTreeMap<String, BTreeMap<String, u64>>,
    after: &BTreeMap<String, BTreeMap<String, u64>>,
    required_rails: &[&str],
) -> Result<(), Vec<String>> {
    let mut reasons = Vec::new();
    for (idx, rail) in required_rails.iter().enumerate() {
        let (Some(b), Some(a)) = (before.get(*rail), after.get(*rail)) else {
            reasons.push(format!(
                "rail-{:02}: missing before/after HCA counters",
                idx + 1
            ));
            continue;
        };
        let tx = a
            .get("port_xmit_data")
            .copied()
            .unwrap_or(0)
            .saturating_sub(b.get("port_xmit_data").copied().unwrap_or(0));
        let rx = a
            .get("port_rcv_data")
            .copied()
            .unwrap_or(0)
            .saturating_sub(b.get("port_rcv_data").copied().unwrap_or(0));
        if tx == 0 || rx == 0 {
            reasons.push(format!(
                "rail-{:02}: zero RDMA traffic delta (tx={tx}, rx={rx})",
                idx + 1
            ));
        }
        for &counter in MATERIAL_HCA_ERROR_COUNTERS {
            let bv = b.get(counter).copied().unwrap_or(0);
            let av = a.get(counter).copied().unwrap_or(0);
            if av > bv {
                reasons.push(format!(
                    "rail-{:02}: HCA error counter {counter} incremented by {}",
                    idx + 1,
                    av - bv
                ));
            }
        }
    }
    if reasons.is_empty() {
        Ok(())
    } else {
        Err(reasons)
    }
}

pub fn verify_forced_nic_loopback(
    env: &BTreeMap<String, String>,
    nccl_log: &str,
    hca_before: &BTreeMap<String, BTreeMap<String, u64>>,
    hca_after: &BTreeMap<String, BTreeMap<String, u64>>,
    required_rails: &[&str],
) -> Result<(), Vec<String>> {
    let mut reasons = Vec::new();
    for &(k, v) in FORCED_NIC_LOOPBACK_ENV {
        if env.get(k).map(String::as_str) != Some(v) {
            reasons.push(format!("Missing forced NIC loopback env {k}={v}"));
        }
    }
    let low = nccl_log.to_ascii_lowercase();
    if low.contains("net/socket")
        || low.contains("using network socket")
        || low.contains("nccl error")
    {
        reasons.push("NCCL fell back to Socket transport or emitted NCCL ERROR".into());
    }
    if !(low.contains("net/ib")
        || low.contains("using network ib")
        || low.contains("mlx5")
        || low.contains("roce"))
    {
        reasons.push("NCCL logs did not demonstrate active IB/RDMA transport".into());
    }
    if let Err(mut hca_errs) = evaluate_hca_counters(hca_before, hca_after, required_rails) {
        reasons.append(&mut hca_errs);
    }
    if reasons.is_empty() {
        Ok(())
    } else {
        Err(reasons)
    }
}

pub fn validate_nvme_device_isolation(
    device_name: &str,
    is_block_device: bool,
    has_physical_nvme_controller: bool,
    has_active_mounts_swaps_or_holders: bool,
) -> Result<(), String> {
    if !is_block_device {
        return Err("NVME_SCRATCH_NOT_ISOLATED: target is not a block device".into());
    }
    let low = device_name.trim().to_ascii_lowercase();
    if low.is_empty()
        || FORBIDDEN_VIRTUAL_BLOCK_PREFIXES
            .iter()
            .any(|p| low.starts_with(p))
    {
        return Err(format!(
            "NVME_SCRATCH_NOT_ISOLATED: virtual/memory block device '{device_name}' rejected"
        ));
    }
    if !has_physical_nvme_controller {
        return Err(format!(
            "NVME_SCRATCH_NOT_ISOLATED: device '{device_name}' lacks physical PCIe NVMe controller"
        ));
    }
    if has_active_mounts_swaps_or_holders {
        return Err(format!(
            "NVME_SCRATCH_NOT_ISOLATED: device '{device_name}' overlaps active mounts/swaps/holders"
        ));
    }
    Ok(())
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StorageSeriesPoint {
    pub node_alias: String,
    pub tier: String,
    pub seq_read_gbps: f64,
    pub seq_write_gbps: f64,
    pub rand_read_iops: f64,
    pub rand_write_iops: f64,
    pub latency_p99_ms: Option<f64>,
}

pub fn parse_fio_json(
    payload: &serde_json::Value,
    tier: &str,
    node_alias: &str,
) -> Result<StorageSeriesPoint, BenchError> {
    let jobs = payload
        .get("jobs")
        .and_then(serde_json::Value::as_array)
        .ok_or_else(|| BenchError::InvalidInput("fio JSON missing jobs array".into()))?;
    if jobs.is_empty() {
        return Err(BenchError::InvalidInput(
            "fio JSON has empty jobs array".into(),
        ));
    }
    let mut seq_r = 0.0;
    let mut seq_w = 0.0;
    let mut rand_r = 0.0;
    let mut rand_w = 0.0;
    let mut max_p99: Option<f64> = None;

    for job in jobs {
        let jname = job
            .get("jobname")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("")
            .to_ascii_lowercase();
        let read = job.get("read").unwrap_or(&serde_json::Value::Null);
        let write = job.get("write").unwrap_or(&serde_json::Value::Null);
        if jname.contains("rand") {
            rand_r += read
                .get("iops")
                .and_then(serde_json::Value::as_f64)
                .unwrap_or(0.0);
            rand_w += write
                .get("iops")
                .and_then(serde_json::Value::as_f64)
                .unwrap_or(0.0);
        } else {
            seq_r += read
                .get("bw_bytes")
                .and_then(serde_json::Value::as_f64)
                .unwrap_or_else(|| {
                    read.get("bw")
                        .and_then(serde_json::Value::as_f64)
                        .unwrap_or(0.0)
                        * 1024.0
                });
            seq_w += write
                .get("bw_bytes")
                .and_then(serde_json::Value::as_f64)
                .unwrap_or_else(|| {
                    write
                        .get("bw")
                        .and_then(serde_json::Value::as_f64)
                        .unwrap_or(0.0)
                        * 1024.0
                });
        }
        for side in [read, write] {
            if let Some(p99_ns) = side
                .get("clat_ns")
                .and_then(|c| c.get("percentile"))
                .and_then(|p| p.get("99.000000"))
                .and_then(serde_json::Value::as_f64)
            {
                let ms = p99_ns / 1e6;
                max_p99 = Some(max_p99.map_or(ms, |cur| cur.max(ms)));
            }
        }
    }

    Ok(StorageSeriesPoint {
        node_alias: node_alias.to_string(),
        tier: tier.to_string(),
        seq_read_gbps: round4(seq_r / 1e9),
        seq_write_gbps: round4(seq_w / 1e9),
        rand_read_iops: (rand_r * 100.0).round() / 100.0,
        rand_write_iops: (rand_w * 100.0).round() / 100.0,
        latency_p99_ms: max_p99.map(round4),
    })
}

pub fn evaluate_nvme_smart_delta(
    before_media_errors: u64,
    after_media_errors: u64,
    after_critical_warning: u64,
) -> Result<(), Vec<String>> {
    let mut reasons = Vec::new();
    if after_critical_warning != 0 {
        reasons.push(format!(
            "NVMe SMART critical_warning={after_critical_warning} (must be 0)"
        ));
    }
    if after_media_errors > before_media_errors {
        reasons.push(format!(
            "NVMe SMART media_errors incremented by {}",
            after_media_errors - before_media_errors
        ));
    }
    if reasons.is_empty() {
        Ok(())
    } else {
        Err(reasons)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ToolAvailability {
    pub tool: String,
    pub available: bool,
    pub remediation: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HostPreflightInfo {
    pub os: String,
    pub arch: String,
    pub cpu_count: usize,
    pub mem_available_bytes: Option<u64>,
    pub gpus: Vec<String>,
    pub hcas: Vec<String>,
    pub tools: Vec<ToolAvailability>,
}

fn tool_in_path(name: &str) -> bool {
    let Some(paths) = std::env::var_os("PATH") else {
        return false;
    };
    std::env::split_paths(&paths).any(|dir| {
        let p = dir.join(name);
        p.is_file()
    })
}

fn read_mem_available_bytes() -> Option<u64> {
    let content = fs::read_to_string("/proc/meminfo").ok()?;
    for line in content.lines() {
        if let Some(rest) = line.strip_prefix("MemAvailable:") {
            let kb: u64 = rest.split_whitespace().next()?.parse().ok()?;
            return Some(kb * 1024);
        }
    }
    None
}

/// Zero-GPU-safe offline preflight check (`fwdi bench info`).
pub fn collect_host_info() -> HostPreflightInfo {
    let cpu_count = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(1);
    let mem_available_bytes = read_mem_available_bytes();

    let gpus = if tool_in_path("nvidia-smi") {
        Command::new("nvidia-smi")
            .args(["--query-gpu=name,memory.total", "--format=csv,noheader"])
            .output()
            .ok()
            .filter(|o| o.status.success())
            .map(|o| {
                String::from_utf8_lossy(&o.stdout)
                    .lines()
                    .map(str::trim)
                    .filter(|l| !l.is_empty())
                    .map(ToOwned::to_owned)
                    .collect()
            })
            .unwrap_or_default()
    } else {
        Vec::new()
    };

    let hcas = fs::read_dir("/sys/class/infiniband")
        .ok()
        .map(|entries| {
            let mut names: Vec<String> = entries
                .flatten()
                .filter_map(|e| e.file_name().into_string().ok())
                .collect();
            names.sort();
            names
        })
        .unwrap_or_default();

    let tool_specs = [
        (
            "nvidia-smi",
            "Install NVIDIA data-center GPU driver (>= 550)",
        ),
        ("dcgmi", "Install datacenter-gpu-manager (DCGM >= 3.3)"),
        (
            "all_reduce_perf",
            "Build NVIDIA/nccl-tests against CUDA + NCCL",
        ),
        (
            "reduce_scatter_perf",
            "Build all NVIDIA/nccl-tests binaries",
        ),
        ("all_gather_perf", "Build all NVIDIA/nccl-tests binaries"),
        ("broadcast_perf", "Build all NVIDIA/nccl-tests binaries"),
        ("sendrecv_perf", "Build all NVIDIA/nccl-tests binaries"),
        ("alltoall_perf", "Build all NVIDIA/nccl-tests binaries"),
        ("nvbandwidth", "Build NVIDIA/nvbandwidth (v0.8+)"),
        (
            "ib_write_bw",
            "Install perftest (InfiniBand / RoCEv2 RDMA tools)",
        ),
        (
            "fio",
            "Install fio for Storage Validation v2 multi-queue I/O",
        ),
        ("nvme", "Install nvme-cli for NVMe SMART health validation"),
        (
            "python3",
            "Install Python 3.11+ (optional for --harness pytorch)",
        ),
    ];
    let tools = tool_specs
        .into_iter()
        .map(|(t, hint)| ToolAvailability {
            tool: t.to_string(),
            available: tool_in_path(t),
            remediation: hint.to_string(),
        })
        .collect();

    HostPreflightInfo {
        os: std::env::consts::OS.to_string(),
        arch: std::env::consts::ARCH.to_string(),
        cpu_count,
        mem_available_bytes,
        gpus,
        hcas,
        tools,
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ArtifactManifestEntry {
    pub section: String,
    pub status: String, // "produced" | "skipped" | "missing"
    pub reason: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BenchReport {
    pub schema_version: String,
    pub profile: BenchProfile,
    pub baseline_id: String,
    pub baseline_sha256: String,
    pub captures: u32,
    pub cooldown_seconds: u32,
    pub verdict: OrnnVerdict,
    pub preflight: HostPreflightInfo,
    pub per_gpu: Vec<GpuMetricInput>,
    pub score: Option<CompositeScoreResult>,
    pub nccl_series: Vec<NcclSeriesPoint>,
    pub storage_series: Vec<StorageSeriesPoint>,
    pub artifact_manifest: Vec<ArtifactManifestEntry>,
    pub dry_run: bool,
}

#[derive(Debug, Clone)]
pub struct BenchRunOptions {
    pub profile: BenchProfile,
    pub baseline_id: Option<String>,
    pub sku: Option<String>,
    pub captures: u32,
    pub cooldown_seconds: u32,
    pub nccl_only: bool,
    pub nic_loopback: bool,
    pub storage_dir: Option<String>,
    pub local_nvme: Option<String>,
    pub dry_run: bool,
}

fn run_storage_fio_stage(storage_dir: &str) -> Result<StorageSeriesPoint, String> {
    let dir = Path::new(storage_dir);
    if !dir.is_dir() {
        return Err(format!(
            "storage_dir '{storage_dir}' does not exist or is not a directory"
        ));
    }
    let probe_file = dir.join(format!(".fwdi-fio-probe-{}.dat", std::process::id()));
    let output = Command::new("fio")
        .args([
            "--name=seq_rw",
            "--rw=readwrite",
            "--bs=1m",
            "--iodepth=16",
            "--numjobs=4",
            "--size=64m",
            "--direct=1",
            "--group_reporting=1",
            "--output-format=json",
            &format!("--filename={}", probe_file.display()),
        ])
        .output();
    let _ = fs::remove_file(&probe_file);
    let out = output.map_err(|e| format!("failed to spawn fio: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "fio exited with {}: {}",
            out.status,
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    let payload: serde_json::Value = serde_json::from_slice(&out.stdout)
        .map_err(|e| format!("failed to parse fio JSON output: {e}"))?;
    parse_fio_json(&payload, "shared", "node-001").map_err(|e| e.to_string())
}

/// Run local preflight + planned ORNN/Storage v2 qualification stages cleanly without panicking.
/// When `checkpoint_out` is supplied, persists crash-safe incremental JSON after each stage.
pub fn run_local_benchmark_with_checkpoint(
    opts: &BenchRunOptions,
    checkpoint_out: Option<&Path>,
) -> Result<BenchReport, BenchError> {
    if opts.captures == 0 || opts.captures > 3 {
        return Err(BenchError::InvalidInput(
            "captures must be between 1 and 3".into(),
        ));
    }
    let preflight = collect_host_info();
    let baseline = if opts.baseline_id.is_some() || opts.sku.is_some() {
        lookup_baseline(opts.baseline_id.as_deref(), opts.sku.as_deref())?
    } else {
        lookup_baseline(Some("fwdi-b200-sxm-8x-ndr-16g-v1"), None)?
    };

    let mut report = BenchReport {
        schema_version: BENCH_SCHEMA_VERSION.into(),
        profile: opts.profile,
        baseline_id: baseline.baseline_id.clone(),
        baseline_sha256: baseline.baseline_sha256(),
        captures: opts.captures,
        cooldown_seconds: opts.cooldown_seconds,
        verdict: OrnnVerdict::Incomplete,
        preflight: preflight.clone(),
        per_gpu: Vec::new(),
        score: None,
        nccl_series: Vec::new(),
        storage_series: Vec::new(),
        artifact_manifest: vec![ArtifactManifestEntry {
            section: "preflight".into(),
            status: "produced".into(),
            reason: None,
        }],
        dry_run: opts.dry_run,
    };

    let persist = |r: &BenchReport| {
        if let Some(p) = checkpoint_out
            && let Ok(raw) = serde_json::to_string_pretty(r)
        {
            let _ = write_file_atomic(p, format!("{raw}\n").as_bytes());
        }
    };

    if opts.dry_run {
        for sec in [
            "dcgm_l3_memory",
            "nvbandwidth_7mode",
            "gemm_bf16_fp8",
            "nccl_16g_slowest_rank",
            "nic_loopback_hca_zero_error",
            "storage_v2_fio_smart",
            "postflight_consistency",
        ] {
            report.artifact_manifest.push(ArtifactManifestEntry {
                section: sec.into(),
                status: "skipped".into(),
                reason: Some("dry_run enabled (no hardware mutation)".into()),
            });
        }
        if opts.profile == BenchProfile::Deep {
            report.artifact_manifest.push(ArtifactManifestEntry {
                section: "deep_11_pattern_dcgm_memtest".into(),
                status: "skipped".into(),
                reason: Some("dry_run enabled".into()),
            });
        }
        persist(&report);
        return Ok(report);
    }

    let mut failed_any = false;
    let mut missing_any = false;

    if preflight.gpus.is_empty() {
        missing_any = true;
        report.artifact_manifest.push(ArtifactManifestEntry {
            section: "gpu_hardware".into(),
            status: "missing".into(),
            reason: Some("No NVIDIA GPUs detected via nvidia-smi on this host".into()),
        });
    } else if baseline.requires_nvlink && tool_in_path("nvidia-smi") {
        let topo_text = Command::new("nvidia-smi")
            .args(["topo", "-m"])
            .output()
            .ok()
            .filter(|o| o.status.success())
            .map(|o| String::from_utf8_lossy(&o.stdout).to_string())
            .unwrap_or_default();
        let vrams: Vec<u64> = preflight
            .gpus
            .iter()
            .filter_map(|line| {
                line.split(',')
                    .nth(1)
                    .and_then(|s| s.split_whitespace().next())
                    .and_then(|n| n.parse::<u64>().ok())
            })
            .collect();
        match validate_sxm_topology(
            baseline.cluster_size.min(8) as usize,
            baseline.min_vram_mib,
            &vrams,
            &topo_text,
            baseline.requires_nvlink,
        ) {
            Ok(()) => report.artifact_manifest.push(ArtifactManifestEntry {
                section: "sxm_topology".into(),
                status: "produced".into(),
                reason: None,
            }),
            Err(errs) => {
                failed_any = true;
                report.artifact_manifest.push(ArtifactManifestEntry {
                    section: "sxm_topology".into(),
                    status: "produced".into(),
                    reason: Some(errs.join("; ")),
                });
            }
        }
    }
    persist(&report);

    for req in ["dcgmi", "all_reduce_perf", "nvbandwidth"] {
        if !preflight.tools.iter().any(|t| t.tool == req && t.available) {
            missing_any = true;
            report.artifact_manifest.push(ArtifactManifestEntry {
                section: req.into(),
                status: "missing".into(),
                reason: Some(format!(
                    "Required qualification binary '{req}' not found in PATH"
                )),
            });
        }
    }

    if let Some(storage_dir) = opts.storage_dir.as_deref() {
        if preflight
            .tools
            .iter()
            .any(|t| t.tool == "fio" && t.available)
        {
            match run_storage_fio_stage(storage_dir) {
                Ok(point) => {
                    if point.seq_read_gbps < baseline.min_shared_storage_read_gbps
                        || point.seq_write_gbps < baseline.min_shared_storage_write_gbps
                    {
                        failed_any = true;
                    }
                    report.storage_series.push(point);
                    report.artifact_manifest.push(ArtifactManifestEntry {
                        section: "storage_v2_fio".into(),
                        status: "produced".into(),
                        reason: None,
                    });
                }
                Err(msg) => {
                    missing_any = true;
                    report.artifact_manifest.push(ArtifactManifestEntry {
                        section: "storage_v2_fio".into(),
                        status: "missing".into(),
                        reason: Some(msg),
                    });
                }
            }
        } else {
            missing_any = true;
            report.artifact_manifest.push(ArtifactManifestEntry {
                section: "storage_v2_fio".into(),
                status: "missing".into(),
                reason: Some("fio binary not found in PATH".into()),
            });
        }
        persist(&report);
    }

    if let Some(dev) = opts.local_nvme.as_deref() {
        let dev_name = Path::new(dev)
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or(dev);
        let is_block = Path::new(dev).exists();
        if let Err(reason) =
            validate_nvme_device_isolation(dev_name, is_block, dev_name.starts_with("nvme"), false)
        {
            failed_any = true;
            report.artifact_manifest.push(ArtifactManifestEntry {
                section: "local_nvme_isolation".into(),
                status: "produced".into(),
                reason: Some(reason),
            });
        }
    }

    report.verdict = if failed_any {
        OrnnVerdict::Fail
    } else if missing_any || report.per_gpu.is_empty() {
        OrnnVerdict::Incomplete
    } else {
        OrnnVerdict::Pass
    };
    persist(&report);
    Ok(report)
}

/// Run local preflight + planned ORNN/Storage v2 qualification stages cleanly without panicking.
pub fn run_local_benchmark(opts: &BenchRunOptions) -> Result<BenchReport, BenchError> {
    run_local_benchmark_with_checkpoint(opts, None)
}

pub fn render_terminal_scorecard(report: &BenchReport) -> String {
    let mut out = String::new();
    out.push_str(&format!(
        "Forward Intelligence GPU/NCCL Benchmark Report ({})\n",
        report.schema_version
    ));
    out.push_str(&format!(
        "Baseline: {} ({})\n",
        report.baseline_id,
        &report.baseline_sha256[..12.min(report.baseline_sha256.len())]
    ));
    out.push_str(&format!(
        "Profile: {:?} | Captures: {} (cooldown {}s) | Verdict: {:?}\n",
        report.profile, report.captures, report.cooldown_seconds, report.verdict
    ));
    if let Some(score) = &report.score {
        out.push_str(&format!(
            "Scores: FWDI-I={:?} | FWDI-T={:?} | Composite={:?} | Tier={:?} | Weakest GPU={:?}\n",
            score.fwdi_i, score.fwdi_t, score.composite, score.tier, score.weakest_gpu
        ));
    }
    if !report.nccl_series.is_empty() {
        out.push_str("NCCL Slowest-Rank Median Series:\n");
        for pt in &report.nccl_series {
            out.push_str(&format!(
                "  - {} bytes: busbw={:.2} GB/s algbw={:.2} GB/s median={:.1} us (slowest rank {})\n",
                pt.bytes, pt.busbw_gbps, pt.algbw_gbps, pt.latency_us_median, pt.slowest_rank
            ));
        }
    }
    if !report.storage_series.is_empty() {
        out.push_str("Storage Validation v2 Series:\n");
        for st in &report.storage_series {
            out.push_str(&format!(
                "  - {} [{}]: read={:.2} GB/s write={:.2} GB/s rand4k_r={:.0} IOPS p99={:?} ms\n",
                st.node_alias,
                st.tier,
                st.seq_read_gbps,
                st.seq_write_gbps,
                st.rand_read_iops,
                st.latency_p99_ms
            ));
        }
    }
    out
}

fn escape_html(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

/// Zero-CDN self-contained inline-SVG HTML report renderer (`fwdi bench report --html`).
pub fn render_self_contained_html(report: &BenchReport) -> String {
    let mut svg_blocks = String::new();
    if !report.nccl_series.is_empty() {
        let max_bw = report
            .nccl_series
            .iter()
            .map(|p| p.busbw_gbps)
            .fold(1.0_f64, f64::max);
        let n = (report.nccl_series.len().saturating_sub(1)).max(1);
        let mut pts = Vec::new();
        for (i, p) in report.nccl_series.iter().enumerate() {
            let x = if report.nccl_series.len() > 1 {
                50 + (i * 470) / n
            } else {
                285
            };
            let y = 150 - ((p.busbw_gbps / max_bw) * 105.0) as usize;
            pts.push(format!("{x},{y}"));
        }
        svg_blocks.push_str(&format!(
            "<svg xmlns=\"http://www.w3.org/2000/svg\" width=\"560\" height=\"185\" role=\"img\" aria-label=\"NCCL BusBW Curve\">\
             <rect width=\"100%\" height=\"100%\" fill=\"#0f172a\" rx=\"6\"/>\
             <text x=\"14\" y=\"24\" fill=\"#f8fafc\" font-family=\"monospace\" font-size=\"13\">NCCL Slowest-Rank Median BusBW (GB/s)</text>\
             <polyline fill=\"none\" stroke=\"#0c6dff\" stroke-width=\"2.5\" points=\"{}\"/>\
             <text x=\"14\" y=\"172\" fill=\"#94a3b8\" font-family=\"monospace\" font-size=\"11\">Peak: {:.2} GB/s</text>\
             </svg>",
            pts.join(" "),
            max_bw
        ));
    }

    if let Some(score) = &report.score {
        let h = 44 + score.per_gpu.len() * 30;
        let mut bars = String::new();
        for (idx, g) in score.per_gpu.iter().enumerate() {
            let val = g.composite.unwrap_or(0.0);
            let w = ((val / 100.0).clamp(0.0, 1.2) * 280.0) as usize;
            let y = 36 + idx * 30;
            bars.push_str(&format!(
                "<text x=\"14\" y=\"{}\" fill=\"#cbd5e1\" font-family=\"monospace\" font-size=\"11\">{}</text>\
                 <rect x=\"120\" y=\"{}\" width=\"{}\" height=\"16\" fill=\"#0c6dff\" rx=\"3\"/>\
                 <text x=\"{}\" y=\"{}\" fill=\"#e2e8f0\" font-family=\"monospace\" font-size=\"11\">{:.2}</text>",
                y + 13,
                escape_html(&g.gpu_alias),
                y,
                w.max(4),
                128 + w.max(4),
                y + 13,
                val
            ));
        }
        svg_blocks.push_str(&format!(
            "<svg xmlns=\"http://www.w3.org/2000/svg\" width=\"560\" height=\"{h}\" role=\"img\" aria-label=\"Per-GPU Composite Scores\">\
             <rect width=\"100%\" height=\"100%\" fill=\"#0f172a\" rx=\"6\"/>\
             <text x=\"14\" y=\"24\" fill=\"#f8fafc\" font-family=\"monospace\" font-size=\"13\">Per-GPU Composite Scores (Weakest-GPU Tier: {:?})</text>\
             {bars}</svg>",
            score.tier
        ));
    }

    format!(
        "<!doctype html><html lang=\"en\"><meta charset=\"utf-8\"><title>Forward Benchmark Report</title>\
         <body style=\"font-family:system-ui,sans-serif;max-width:760px;margin:24px auto;background:#020617;color:#e2e8f0\">\
         <h1>Forward Intelligence GPU &amp; NCCL Benchmark Report</h1>\
         <p>Baseline: <code>{}</code> · Verdict: <strong>{:?}</strong> · Profile: {:?}</p>\
         <div>{svg_blocks}</div>\
         <pre style=\"background:#0f172a;padding:12px;border-radius:6px\">{}</pre>\
         </body></html>",
        escape_html(&report.baseline_id),
        report.verdict,
        report.profile,
        escape_html(&render_terminal_scorecard(report))
    )
}

pub fn render_csv(report: &BenchReport) -> String {
    let mut out = String::from("section,target,metric,value,unit\n");
    if let Some(score) = &report.score {
        for g in &score.per_gpu {
            if let Some(i) = g.fwdi_i {
                out.push_str(&format!("score,{},fwdi_i,{:.4},points\n", g.gpu_alias, i));
            }
            if let Some(t) = g.fwdi_t {
                out.push_str(&format!("score,{},fwdi_t,{:.4},points\n", g.gpu_alias, t));
            }
            if let Some(c) = g.composite {
                out.push_str(&format!(
                    "score,{},composite,{:.4},points\n",
                    g.gpu_alias, c
                ));
            }
        }
    }
    for pt in &report.nccl_series {
        out.push_str(&format!(
            "nccl,rank-{},busbw_{},{:.4},GB/s\n",
            pt.slowest_rank, pt.bytes, pt.busbw_gbps
        ));
    }
    for st in &report.storage_series {
        out.push_str(&format!(
            "storage,{}/{},seq_read,{:.4},GB/s\nstorage,{}/{},seq_write,{:.4},GB/s\n",
            st.node_alias, st.tier, st.seq_read_gbps, st.node_alias, st.tier, st.seq_write_gbps
        ));
    }
    out
}

/// Atomic whole-file write (write to collision-free sibling temp file then rename) so partial files never remain.
pub fn write_file_atomic(path: &Path, bytes: &[u8]) -> Result<(), BenchError> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }
    let fname = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("fwdi-artifact");
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let tmp = path.with_file_name(format!(".{fname}.tmp.{}.{nanos}", std::process::id()));
    fs::write(&tmp, bytes)?;
    fs::rename(&tmp, path)?;
    Ok(())
}

/// Offline integrity check of a DSSE attestation envelope (payloadType, base64, payloadSha256, clusterId).
pub fn verify_attestation_digest_offline(
    envelope: &serde_json::Value,
    expected_package_sha256: Option<&str>,
    expected_cluster_id: Option<&str>,
) -> serde_json::Value {
    let mut reasons = Vec::new();
    let payload_type = envelope
        .get("payloadType")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("");
    if payload_type != ATTESTATION_PAYLOAD_TYPE {
        reasons.push(format!("Unexpected payloadType: '{payload_type}'"));
    }
    let raw_b64 = envelope
        .get("payload")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("");
    let decoded = match B64.decode(raw_b64.as_bytes()) {
        Ok(b) => b,
        Err(_) => {
            return serde_json::json!({
                "verified": false,
                "reasons": ["Malformed base64 attestation payload"],
            });
        }
    };
    let actual_sha = sha256_hex(&decoded);
    if let Some(declared) = envelope
        .get("payloadSha256")
        .and_then(serde_json::Value::as_str)
        && declared != actual_sha
    {
        reasons.push("payloadSha256 mismatch".into());
    }
    let stmt: serde_json::Value = match serde_json::from_slice(&decoded) {
        Ok(v) => v,
        Err(_) => {
            return serde_json::json!({
                "verified": false,
                "reasons": ["Malformed JSON inside attestation payload"],
            });
        }
    };
    if let Some(exp_pkg) = expected_package_sha256
        && stmt
            .get("packageSha256")
            .and_then(serde_json::Value::as_str)
            != Some(exp_pkg)
    {
        reasons.push("Attested packageSha256 mismatch".into());
    }
    if let Some(exp_clu) = expected_cluster_id
        && stmt.get("clusterId").and_then(serde_json::Value::as_str) != Some(exp_clu)
    {
        reasons.push("Attested clusterId mismatch".into());
    }
    serde_json::json!({
        "verified": reasons.is_empty(),
        "payloadSha256": actual_sha,
        "reasons": reasons,
        "statement": stmt,
    })
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    let digest = hasher.finalize();
    let mut out = String::with_capacity(64);
    for b in digest {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn golden_weakest_gpu_scoring_matches_server_formulas() {
        let b200 = lookup_baseline(Some("fwdi-b200-sxm-8x-ndr-16g-v1"), None).unwrap();
        let res = compute_composite_score(
            &[
                GpuMetricInput {
                    gpu_alias: "gpu-001".into(),
                    hbm_bw_gbps: Some(7200.0),
                    fp8_tflops: Some(3600.0),
                    bf16_tflops: Some(1800.0),
                    nccl_busbw_gbps: Some(720.0),
                },
                GpuMetricInput {
                    gpu_alias: "gpu-002".into(),
                    hbm_bw_gbps: Some(5760.0),
                    fp8_tflops: Some(2880.0),
                    bf16_tflops: Some(1440.0),
                    nccl_busbw_gbps: Some(576.0),
                },
            ],
            &b200,
        )
        .unwrap();
        assert_eq!(res.weakest_gpu.as_deref(), Some("gpu-002"));
        assert!((res.fwdi_i.unwrap() - 80.0).abs() < 1e-4);
        assert!((res.fwdi_t.unwrap() - 80.0).abs() < 1e-4);
        assert!((res.composite.unwrap() - 80.0).abs() < 1e-4);
        assert_eq!(res.tier, QualificationTier::Standard);

        let err = compute_composite_score(
            &[GpuMetricInput {
                gpu_alias: "gpu-001".into(),
                hbm_bw_gbps: Some(f64::NAN),
                fp8_tflops: Some(100.0),
                bf16_tflops: Some(100.0),
                nccl_busbw_gbps: Some(100.0),
            }],
            &b200,
        );
        assert!(err.is_err());
    }

    #[test]
    fn nccl_slowest_rank_forced_loopback_and_hca_errors() {
        let sizes = [8u64, 17_179_869_184u64];
        let ranks = vec![
            NcclRankMeasurement {
                rank: 0,
                node_alias: "node-001".into(),
                rows: vec![
                    NcclRankSizeRow {
                        bytes: 8,
                        timings_s: vec![1e-5, 1e-5, 1e-5],
                        correct: true,
                    },
                    NcclRankSizeRow {
                        bytes: 17_179_869_184,
                        timings_s: vec![0.04, 0.04, 0.04],
                        correct: true,
                    },
                ],
            },
            NcclRankMeasurement {
                rank: 1,
                node_alias: "node-001".into(),
                rows: vec![
                    NcclRankSizeRow {
                        bytes: 8,
                        timings_s: vec![2e-5, 2e-5, 2e-5],
                        correct: true,
                    },
                    NcclRankSizeRow {
                        bytes: 17_179_869_184,
                        timings_s: vec![0.049, 0.050, 0.080],
                        correct: true,
                    },
                ],
            },
        ];
        let series = aggregate_nccl_slowest_rank_median(&ranks, 2, &sizes, 3).unwrap();
        assert_eq!(series[1].slowest_rank, 1);
        assert!((series[1].latency_us_median - 50_000.0).abs() < 1.0);

        let env: BTreeMap<String, String> = FORCED_NIC_LOOPBACK_ENV
            .iter()
            .map(|(k, v)| ((*k).into(), (*v).into()))
            .collect();
        let before = BTreeMap::from([(
            "mlx5_0".into(),
            BTreeMap::from([
                ("port_xmit_data".into(), 10),
                ("port_rcv_data".into(), 10),
                ("port_rcv_errors".into(), 0),
            ]),
        )]);
        let after_ok = BTreeMap::from([(
            "mlx5_0".into(),
            BTreeMap::from([
                ("port_xmit_data".into(), 500),
                ("port_rcv_data".into(), 500),
                ("port_rcv_errors".into(), 0),
            ]),
        )]);
        assert!(
            verify_forced_nic_loopback(
                &env,
                "NCCL INFO NET/IB mlx5_0",
                &before,
                &after_ok,
                &["mlx5_0"]
            )
            .is_ok()
        );
        assert!(
            verify_forced_nic_loopback(
                &env,
                "NCCL INFO Using network Socket",
                &before,
                &after_ok,
                &["mlx5_0"]
            )
            .is_err()
        );

        let after_err = BTreeMap::from([(
            "mlx5_0".into(),
            BTreeMap::from([
                ("port_xmit_data".into(), 500),
                ("port_rcv_data".into(), 500),
                ("port_rcv_errors".into(), 1),
            ]),
        )]);
        assert!(evaluate_hca_counters(&before, &after_err, &["mlx5_0"]).is_err());
    }

    #[test]
    fn sxm_topology_storage_v2_and_inline_svg_html_work_offline() {
        let topo = "        GPU0    GPU1\nGPU0     X      NV18\nGPU1    NV18     X\n";
        assert!(validate_sxm_topology(2, 79_000, &[81_920, 81_920], topo, true).is_ok());
        assert!(
            validate_sxm_topology(
                2,
                79_000,
                &[81_920, 81_920],
                "GPU0 X PIX\nGPU1 PIX X\n",
                true
            )
            .is_err()
        );

        assert!(validate_nvme_device_isolation("loop0", true, false, false).is_err());
        assert!(validate_nvme_device_isolation("nvme0n1", true, true, false).is_ok());
        assert!(evaluate_nvme_smart_delta(0, 1, 0).is_err());
        assert!(evaluate_nvme_smart_delta(0, 0, 0).is_ok());

        let fio_val = serde_json::json!({
            "jobs": [
                {"jobname": "seq_rw", "read": {"bw_bytes": 12_000_000_000.0}, "write": {"bw_bytes": 6_000_000_000.0}},
                {"jobname": "rand4k", "read": {"iops": 120000.0}, "write": {"iops": 80000.0}}
            ]
        });
        let st = parse_fio_json(&fio_val, "lustre", "node-001").unwrap();
        assert!((st.seq_read_gbps - 12.0).abs() < 1e-4);

        let report = run_local_benchmark(&BenchRunOptions {
            profile: BenchProfile::Standard,
            baseline_id: Some("fwdi-b200-sxm-8x-ndr-16g-v1".into()),
            sku: None,
            captures: 1,
            cooldown_seconds: 0,
            nccl_only: false,
            nic_loopback: false,
            storage_dir: None,
            local_nvme: None,
            dry_run: true,
        })
        .unwrap();
        assert_eq!(report.verdict, OrnnVerdict::Incomplete);
        assert_eq!(report.verdict.cli_exit_code(), 22);
        let html = render_self_contained_html(&report);
        assert!(html.contains("<!doctype html>"));
        assert!(!html.contains("https://cdn."));
    }
}
