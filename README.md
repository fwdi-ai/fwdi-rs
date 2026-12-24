# Forward Intelligence Rust SDK & Native CLI (`fwdi-rs`)

[![License](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)
[![Docs](https://img.shields.io/badge/docs-docs.fwdi.ai-0C6DFF.svg)](https://docs.fwdi.ai)

Official async Rust SDK (`fwdi` / `fwdi-client`) and single-binary native CLI (`fwdi`) for **Forward Intelligence** (`api.fwdi.ai`, `bff.fwdi.ai`, and `auth.fwdi.ai`). Built on `reqwest` with `rustls-tls` and zero OpenSSL dependencies.

## Install

```bash
# Homebrew (macOS & Linux)
brew install fwdi-ai/tap/fwdi

# Distroless multi-arch container (Sigstore Cosign signed)
docker run --rm -e FWDI_API_KEY ghcr.io/fwdi-ai/fwdi:latest models list

# Or add the Rust SDK to a Cargo workspace
cargo add fwdi fwdi-client
```

For full Python CLI parity (including `$0`-burn `fwdi local`, Reimaginer, Architect, Studio, and SecOps), install `uv tool install fwdi`.

## 60-Second Quickstart

```bash
# Authenticate interactively via browser (OAuth 2.1 PKCE) or with an API key
fwdi auth login --browser
# fwdi auth login --key "$FWDI_API_KEY"

# Verify endpoint connectivity and latency
fwdi doctor --output table

# Stream a chat completion
fwdi inference chat --model "$GRID_MODEL_ID" --prompt "Summarize clause 4.2." --stream
```

### Rust SDK

```rust
use fwdi::{AuthMode, ForwardClient, ForwardClientConfig, list_models};

let client = ForwardClient::new(ForwardClientConfig {
    auth: AuthMode::ApiKey(std::env::var("FWDI_API_KEY")?),
    ..Default::default()
})?;
let models = list_models(&client).await?;
println!("Enabled models: {}", models.len());
```

## Documentation

| Resource | Link |
| :--- | :--- |
| **Quickstart & Platform Guides** | [docs.fwdi.ai/guides/quickstart](https://docs.fwdi.ai/guides/quickstart) |
| **CLI Reference (Python + Rust matrix)** | [docs.fwdi.ai/cli/overview](https://docs.fwdi.ai/cli/overview) |
| **Rust SDK Reference** | [docs.fwdi.ai/sdk/rust/overview](https://docs.fwdi.ai/sdk/rust/overview) |
| **Interactive API Reference (OpenAPI 3.1)** | [docs.fwdi.ai/api-reference/overview](https://docs.fwdi.ai/api-reference/overview) |
| **Coding Agent Skill & Docs MCP** | [fwdi.ai/skill.md](https://fwdi.ai/skill.md) · `https://docs.fwdi.ai/mcp` |

## Verify Locally

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace --locked
cargo package --workspace --locked
```

## License

Apache License 2.0. See [LICENSE](LICENSE).
