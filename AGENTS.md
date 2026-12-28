# Working in `fwdi-ai/fwdi-rs`

Standalone Apache-2.0 repository for the official **Forward Intelligence Rust SDK** (`fwdi-client`, `fwdi`) and **canonical single-binary native CLI** (`fwdi-cli` / `fwdi`), publishing to crates.io, GitHub Releases (static musl Linux, macOS, Windows), GHCR (`ghcr.io/fwdi-ai/fwdi`), and `fwdi-ai/homebrew-tap`.

## Repository Topology & Architectural Mandate

- **Umbrella superproject:** Mounted at `sdks/rust` (`branch = .`) in `fwdi-ai/workspace`. Keep `test` and `main` aligned with superproject gitlinks.
- **Public contract source:** `fwdi-ai/fwdi-openapi` (`public/v1/*`, `partner/v1/*`, `conformance/v1/suite.json`). Every transport behavior, error envelope, retry rule, `Idempotency-Key`, pagination rule, and exit code must pass 100% of `conformance/v1/suite.json`.
- **Canonical Forward CLI (Rust-first):**
  - All new customer CLI commands ship here first — never duplicate new CLI commands into `fwdi-ai/fwdi-python`.
  - Target architecture combines generated types/methods from `fwdi-ai/fwdi-openapi` with a hand-written transport/auth core (`crates/fwdi-client`), a contract-driven command map + `fwdi api` escape hatch (`crates/fwdi-cli`), and a reusable hardware/NCCL benchmarking crate (`crates/fwdi-bench`) backing `fwdi bench {info, run, report, upload}` alongside `fwdi clusters validation` and `fwdi clusters health-checks`.
  - Local GPU, storage & NCCL benchmarking (`fwdi bench`) must follow strict tri-state semantics (`Pass = 0`, `Fail = 1`, `Incomplete = 22`), slowest-rank median NCCL sweeps (up to 16–32 GiB), optional multi-capture repeatability (`--runs 1..3 --cooldown-seconds 60`) with SXM5/NVSwitch topology gate, forced single-node NIC/IB loopback with zero HCA error-counter delta proof, cross-node driver/CUDA/NCCL/HCA-firmware homogeneity with zero SSH-key or firewall mutation, DCGM L3 (`memory.is_allowed=true`), multi-queue `fio` shared + local NVMe storage & `nvme smart-log` health validation, deterministic weakest-GPU `FWDI-I`/`FWDI-T` scoring, atomic whole-file exports, and zero-CDN inline-SVG HTML reports.
- **Canonical hosts:** `https://api.fwdi.ai` (inference/data plane), `https://bff.fwdi.ai` (control plane), and `https://auth.fwdi.ai` (OAuth 2.1 & service accounts).
- **Public OSS hygiene:** Never commit internal issue IDs, customer identifiers, private infrastructure hostnames, or credentials.

## Branch & Promotion Policy

- Feature PRs target `test` (`--base test`).
- Release PRs promote accepted `test` commits to `main` (`--base main`), then tag `vX.Y.Z` to trigger `release.yml` (crates.io trusted publishing, static musl Linux 7-distro gate, Cosign-signed GHCR image, and `fwdi-ai/homebrew-tap` update).

## Planning & Estimation

- Anchor all plans and sequencing to **milestones** and their hierarchy (Initiative → Project → Milestone → Parent issue → Sub-issue) — never calendar days or weeks.

## Local Quality Gate

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace --locked
```

Before cutting a release, verify static musl Linux compatibility (`scripts/verify-static-linux.sh` and `scripts/verify-linux-distros.py`).
