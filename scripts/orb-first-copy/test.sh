#!/usr/bin/env bash
# The vendored crates are outside the Lighthouse workspace.
set -euo pipefail
cd "$(dirname "$0")/../.."
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$PWD/target/first-copy-focused}"
cargo test "$@" --manifest-path third_party/libp2p/gossipsub/Cargo.toml \
    --features partial-messages,metrics --lib
cargo test "$@" --manifest-path third_party/libp2p/quic/Cargo.toml \
    --features tokio --test stream_compliance
