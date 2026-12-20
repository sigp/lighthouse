# GossipSub source for Orbit telemetry

This directory contains `protocols/gossipsub` from
[rust-libp2p 9eb8691c](https://github.com/libp2p/rust-libp2p/tree/9eb8691cd760418305baab4d87c8f4e23573222f/protocols/gossipsub)
under the included MIT license. The Lighthouse workspace uses this copy for the
GossipSub payload-copy observer and [Orbit first-copy experiment](../../../scripts/orb-first-copy/README.md).
Its QUIC transport uses the same upstream revision.

To update the copy, take `protocols/gossipsub` from the workspace's new
libp2p revision and apply the
[payload observer patch](../../../beacon_node/lighthouse_network/patches/rust-libp2p-gossipsub-payload-observer.patch)
from the root of the upstream tree. Reapply the first-copy changes and tests.
In `Cargo.toml`, resolve inherited versions from the upstream manifest and
point libp2p dependencies at the new pinned Git revision. Update Lighthouse's
lockfile and network revision in `common/eth_telemetry/src/client.rs`.
