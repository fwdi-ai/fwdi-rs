# syntax=docker/dockerfile:1.7

FROM rust:1-bookworm AS builder

ARG TARGETARCH

RUN apt-get update \
    && apt-get install -y --no-install-recommends musl-tools binutils \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /src

COPY Cargo.toml Cargo.lock ./
COPY crates ./crates
COPY scripts/verify-static-linux.sh ./scripts/verify-static-linux.sh

RUN set -eu; \
    case "${TARGETARCH:-$(dpkg --print-architecture)}" in \
      amd64|x86_64) MUSL_TARGET="x86_64-unknown-linux-musl"; export CC_x86_64_unknown_linux_musl=musl-gcc ;; \
      arm64|aarch64) MUSL_TARGET="aarch64-unknown-linux-musl"; export CC_aarch64_unknown_linux_musl=musl-gcc ;; \
      *) echo "Unsupported TARGETARCH: ${TARGETARCH}" >&2; exit 1 ;; \
    esac; \
    rustup target add "$MUSL_TARGET"; \
    RUSTFLAGS="-C target-feature=+crt-static" \
      cargo build --locked --release --package fwdi-cli --bin fwdi --target "$MUSL_TARGET"; \
    cp "/src/target/${MUSL_TARGET}/release/fwdi" /src/fwdi; \
    strip /src/fwdi; \
    bash ./scripts/verify-static-linux.sh /src/fwdi

FROM gcr.io/distroless/static-debian12:nonroot

LABEL org.opencontainers.image.title="fwdi" \
      org.opencontainers.image.description="Official Forward Intelligence native Rust CLI" \
      org.opencontainers.image.url="https://www.forwardintelligence.ai/docs" \
      org.opencontainers.image.source="https://github.com/fwdi-ai/fwdi-rs" \
      org.opencontainers.image.licenses="Apache-2.0"

COPY --from=builder --chmod=0755 /src/fwdi /usr/local/bin/fwdi

ENTRYPOINT ["/usr/local/bin/fwdi"]
