# Orbit block publication

The normal Lighthouse build enables this experiment without flags. It applies
to API submissions of Orbit blocks whose root is in this node's local payload
envelope cache. Forwarded blocks and other topics keep their usual fanout.

For each proposal, rank eligible subscribers by their existing GossipSub P2
counter for accepted first deliveries on the beacon-block topic. Require at
least 2.5 points after decay, which takes at least three first deliveries.
Among qualified peers within 0.5 points of the best score, use the lowest live
QUIC RTT. The usual publish score threshold applies, and the peer must have
one QUIC connection to avoid ambiguous routing. The selected peer can be
outside the block mesh.

Queue the first copy ahead of ordinary data on that peer, keeping control
priority and the queue bound. Reserve the message ID and defer the other block
copies and gossip cache until QUIC acknowledges the full framed write, the send
fails, the connection closes, or 300 ms elapse. The selected peer keeps its
ordinary queue expiry and never gets a second copy from this fanout. Unrelated
traffic and in-flight writes can still share the uplink. Without a qualified
peer, use ordinary publication immediately.

An info log per proposal records normal fanout fallback or first-copy fanout
release. Release logs include the selected peer, first-delivery score, RTT,
message ID, reason and elapsed time. Both report whether at least one fanout
copy queued. An ACK confirms transport delivery.
Compare against remote block receipts and fork-choice imports to measure the
effect.

## Source and tests

The workspace pins libp2p at `9eb8691c`. Its in-tree GossipSub and QUIC crates
share a synchronous flush marker in `third_party/libp2p/write-ack`. The local
Quinn 0.11.12 and quinn-proto 0.11.19 expose the contiguous acknowledged offset
of an open send stream. No protocol changes or manual dependency preparation
are required. Keep these versions aligned when updating the transport.

Run `cargo check --locked` and `./scripts/orb-first-copy/test.sh`. The latter
runs the GossipSub unit suite, a three-peer QUIC publication and the QUIC
stream tests using local loopback sockets.
