# Build from the repository root. This is a native-architecture local test image.
FROM rust:1.99.1-bookworm AS toolchain
RUN apt-get update && apt-get install -y --no-install-recommends \
    cmake clang libclang-dev protobuf-compiler \
    && rm -rf /var/lib/apt/lists/*

FROM toolchain AS builder
WORKDIR /lighthouse
COPY . .
ENV CARGO_NET_GIT_FETCH_WITH_CLI=true
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/usr/local/cargo/git \
    --mount=type=cache,target=/lighthouse/target \
    cargo install --path lighthouse --locked --force \
      --features spec-minimal,slasher-lmdb --profile release

FROM ubuntu:24.04
RUN apt-get update && apt-get install -y --no-install-recommends \
    libssl3t64 ca-certificates \
    && rm -rf /var/lib/apt/lists/*
ARG SOURCE_REVISION=unknown
LABEL org.opencontainers.image.revision=$SOURCE_REVISION
LABEL org.opencontainers.image.description="Lighthouse PQ rotating geometry minimal-preset local test"
COPY --from=builder /usr/local/cargo/bin/lighthouse /usr/local/bin/lighthouse
COPY --from=builder /lighthouse/scripts/local_testnet/pq-genesis/lighthouse-pq-bn /usr/local/bin/lighthouse-pq-bn
COPY --from=builder /lighthouse/leanvm-revision /usr/local/share/lighthouse/leanvm-revision
