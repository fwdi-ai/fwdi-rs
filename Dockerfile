# syntax=docker/dockerfile:1.7

FROM rust:1.86-bookworm AS builder

WORKDIR /src

COPY Cargo.toml Cargo.lock ./
COPY crates ./crates

RUN cargo build --locked --release --package fwdi-cli --bin fwdi \
    && strip /src/target/release/fwdi

FROM gcr.io/distroless/cc-debian12:nonroot

LABEL org.opencontainers.image.title="fwdi" \
      org.opencontainers.image.description="Official Forward Intelligence native Rust CLI" \
      org.opencontainers.image.url="https://www.forwardintelligence.ai/docs" \
      org.opencontainers.image.source="https://github.com/fwdi-ai/fwdi-rs" \
      org.opencontainers.image.licenses="Apache-2.0"

COPY --from=builder --chmod=0755 /src/target/release/fwdi /usr/local/bin/fwdi

ENTRYPOINT ["/usr/local/bin/fwdi"]
