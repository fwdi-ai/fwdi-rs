# Forward Intelligence Rust SDK & Native CLI (`fwdi-rs`)

Official Rust SDK and single-binary native CLI (`fwdi`) for Forward Intelligence (`api.fwdi.ai`, `bff.fwdi.ai`, and `auth.fwdi.ai`). Version `0.2.0` targets Forward Public API v1 and conformance contract `1.0.0-alpha.1`.

## Crates

- **`fwdi-client`** (`crates/fwdi-client`): Async Rust SDK built on `reqwest` (`rustls-tls`, zero C/OpenSSL dependencies):
  - Audience-separated authentication across `api.fwdi.ai`, `bff.fwdi.ai`, and `auth.fwdi.ai` (API keys, OAuth 2.1 PKCE tokens with refresh rotation, `client_credentials`, and keyless GitHub Actions / Kubernetes OIDC token exchange).
  - Canonical `ForwardApiError` parsing, automatic `Retry-After` + `Idempotency-Key` retries, `If-Match` / `ETag` optimistic concurrency, and opaque cursor pagination.
  - Native SSE streaming for chat completions (`ForwardClient::chat_completions_stream`).
  - Full resource coverage: `service_accounts`, `deployments`, `models`, `inference`, `files`, `batches`, `agents`, `usage`, `keys`, `clusters`, `sandboxes`, `training`, `evals`, `volumes`, `compute`, `templates`, `apps`, `audit`, and parallel endpoint `probe_endpoints` health checks.
- **`fwdi`** (`crates/fwdi`): Ergonomic top-level crate re-exporting `fwdi-client` plus typed `fwdi::list_models(&client)`.
- **`fwdi-cli`** (`crates/fwdi-cli`): Native single-binary `fwdi` CLI:
  - Structured `--output json|table|yaml` formatting (default `json`) and stable exit codes (`0..9`).
  - Interactive `fwdi auth login --browser` (OAuth 2.1 PKCE S256 with RFC 7591 dynamic client registration and `http://localhost:<port>/callback`), plus API key, client credentials, and keyless OIDC login.
  - Multi-profile `fwdi context list|current|use`, live `fwdi doctor` (`--offline` supported), `0600` local profile storage, and automatic secret redaction.
  - Full subcommand coverage: `auth`, `context`, `doctor`, `service-accounts`, `deployments`, `models`, `inference`, `files`, `batch`, `agent`, `usage`, `keys`, `clusters`, `sandbox`, `train`, `eval`, `volumes`, `compute`, `templates`, `apps`, and `audit`.

## Install

### Homebrew (macOS & Linux)

```bash
brew install fwdi-ai/tap/fwdi
```

### Container Image

Multi-arch (`linux/amd64`, `linux/arm64`) distroless container images are published to GitHub Container Registry and signed with Sigstore Cosign keyless OIDC:

```bash
docker run --rm -e FWDI_API_KEY ghcr.io/fwdi-ai/fwdi:latest models list
```

## Quick Start

```bash
# Authenticate interactively via browser (OAuth 2.1 PKCE S256)
fwdi auth login --browser

# Or authenticate with an API key or service account
fwdi auth login --key "$FWDI_API_KEY"

# Inspect connectivity and latency across auth, grid, and api endpoints
fwdi doctor --output table

# Stream a chat completion
fwdi inference chat --model open/qwen3.8-flash --prompt "Summarize Forward Intelligence" --stream
```

## Verify Locally

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace --locked
cargo package --workspace --locked
```
