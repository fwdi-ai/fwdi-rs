# Forward Intelligence Rust SDK & Native CLI (`fwdi-rs`)

The 0.1.x packages target API v1 and conformance contract `1.0.0-alpha.1`. Minor releases may change methods and types before 1.0. The native CLI is a preview and implements a subset of the Python CLI.

- `fwdi` (`crates/fwdi`): Typed model discovery through `fwdi::list_models(&client)`. This library installs no executable.
- `fwdi-client` (`crates/fwdi-client`): Async Rust SDK built on `reqwest` (`rustls-tls`, zero C/OpenSSL dependencies) with audience-separated OAuth 2.1 `client_credentials` & keyless GitHub Actions / Kubernetes OIDC token exchange, canonical `ForwardApiError` parsing, automatic `Retry-After` + `Idempotency-Key` retries, `If-Match` / `ETag` optimistic concurrency, and opaque cursor pagination.
- `fwdi-cli` (`crates/fwdi-cli`): Native `fwdi` binary with JSON output, 0600 local profile storage, secret redaction, and stable exit codes (`0..9`).

## Verify

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```
