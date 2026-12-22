# Forward Intelligence Rust SDK & Native CLI (`fwdi-rs`)

Official Rust workspace containing:

- `fwdi-client` (`crates/fwdi-client`): Async Rust SDK built on `reqwest` (`rustls-tls`, zero C/OpenSSL dependencies) with audience-separated OAuth 2.1 `client_credentials` & keyless GitHub Actions / Kubernetes OIDC token exchange, canonical `ForwardApiError` parsing, automatic `Retry-After` + `Idempotency-Key` retries, `If-Match` / `ETag` optimistic concurrency, and opaque cursor pagination.
- `fwdi-cli` (`crates/fwdi-cli`): Native `fwdi` binary with JSON output, 0600 local profile storage, secret redaction, and stable exit codes (`0..9`).

## Verify

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```
