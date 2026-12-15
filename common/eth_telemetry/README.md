# Orbit devnet measurement events

Lighthouse exports the wire `eth.telemetry/0.6` events defined by
[pq-measurement-spec at fbd0188](https://github.com/ethDreamer/pq-measurement-spec/tree/fbd01887e8869c4a4c8415082b25b15324648a5e).

- On a beacon node, select any combination with `--telemetry-events=cl,orbit,bandwidth`.
- On a validator client, use `--telemetry-events=orbit` for the proposer scheduler.
- Set `eth.node.id` in `OTEL_RESOURCE_ATTRIBUTES` on each emitter. Use the same node ID
  for the paired BN and VC. Each process generates a separate `service.instance.id`.
  Set `eth.deployment.ref` to a shared deployment reference when available.
- Configure the standalone event exporter with the standard `OTEL_EXPORTER_OTLP_*`
  variables. Logs support gRPC and HTTP/protobuf. Bandwidth counters use the
  `OTEL_EXPORTER_OTLP_METRICS_*` settings with the standard general-variable fallback.

## Sampling individual votes

The beacon node also accepts the independent `cl-attestation` and `cl-ptc`
selectors. For four positions per epoch on each profile, use:

```text
--telemetry-events=cl,orbit,bandwidth,cl-attestation,cl-ptc
--telemetry-attestation-slots=4,8,16,24
--telemetry-ptc-slots=6,10,18,26
```

Overlapping sampling lists are supported. Omitting a list selects every slot
for its enabled profile. Both outbound and inbound hooks use the decoded vote
slot modulo the chain's slots per epoch. CL block and bandwidth collection and
effective attestation-subnet history remain continuous.

Orbit emits the native XMSS signed SSZ root, the actual GossipSub ID and topic,
and the vote's encoding digest. Individual Orbit attestations use the observed
subnet, which is 0 with the current single-subnet geometry. Subscription
snapshots and accepted changes reflect the GossipSub behaviour's local
membership. A late decoded vote remains in the sample for its vote slot.

Set `eth.cl.producer.ref` in `OTEL_RESOURCE_ATTRIBUTES` when explicit
deployment evidence ties this BN's API vote handoffs to a designated VC. The
ordinary API handoff otherwise has `api_submission` provenance. Each sampled
profile emits its own immutable CL context.

## Observed boundaries

The CL profile records beacon-block application receipt, SSZ decode, gossip
admission and validation, API handoff, the native GossipSub publication result
and import. It carries the existing block root from the API and from gossip
verification. The CL context declares its envelope and readiness gaps. A
GossipSub acknowledgement describes local API acceptance. Network transmission,
remote receipt and durable storage are separate observations.

Orbit construction records come from the BN's native Pq build. They retain the
parent and any candidate root Lighthouse already computed, even if the build
subsequently failed. Ordinary signature packing reuses the native eligibility,
committee, signature, budget and final group operations. Its cut is the
acquisition of the single-attestation pool read lock. Attester-slashing
selection and the resulting reservation are captured from the existing combined
signature budget. A build that ends before the native proposer index is known
increments the proposal observation-loss series.

Orbit verification records cover live gossip, single-block and chain-segment
signature verification. The native short-circuiting XMSS batch counts each
ordinary position just as the check begins. The verifier has no reusable result
cache. The batch reports block-local elapsed time where ordinary signature
work is isolated. Mixed signature sets and batches spanning multiple blocks use
explicit timing gaps. Backfill and processing paths outside these live hooks
are outside the coverage. An early deferral closes its attempt, and reprocessing
opens a fresh local attempt. A gossip receive links to its CL processing
reference when both profiles observe the same attempt.

The VC records authority-provided local proposer duties at discovery. The stable
reservation is identified by the assignment of the local validator to the
slot. Removal from the active assignment closes it; native retries share the
same duty. Signing, construction and pre-dispatch publication failures retain
their terminal phase. The Beacon API may acknowledge a block before GossipSub
acceptance and can return errors after attempted handoff. The VC records these
as unresolved and retains the signed root whenever the existing path computes
it. Inspect the BN's CL result for the actual network disposition. The standard
API omits the exact VC-duty, BN-build and CL-publication references. A root join
requires the uniqueness and producer-path checks in the Orbit spec.

The bandwidth profile exports fixed cumulative decrypted stream counters and
framed Req/Resp counters by canonical method. The stream boundary precedes
negotiation on TCP/Yamux, TCP/Mplex and QUIC. The Req/Resp boundary follows
negotiation and sits beneath the codec. Positive scalar and vectored I/O
counts once, with partial writes retained across later failures. These metric
families overlap. Selected MeshSub protocol totals, topic partitions and native
object-byte windows are unavailable on Orbit's pinned network dependency.

### Gossip payload-copy coverage

The stock dependency lacks the complete and partial copy observer. Its
traffic context marks applicable copy directions `not_exposed` and emits no
copy counters. Orbit's fork-specific topics determine applicability, including
the absence of aggregate-and-proof gossip on a Pq-genesis network.

For a controlled test build, run these commands from a disposable Lighthouse
checkout. The Cargo source overrides update that checkout's lockfile.

```sh
observer=$(mktemp -d)
git clone https://github.com/libp2p/rust-libp2p "$observer"
git -C "$observer" checkout 9eb8691cd760418305baab4d87c8f4e23573222f
git -C "$observer" apply "$PWD/beacon_node/lighthouse_network/patches/rust-libp2p-gossipsub-payload-observer.patch"
cargo build -p lighthouse --features gossipsub-payload-observer \
  --config "patch.\"https://github.com/libp2p/rust-libp2p\".libp2p.path=\"$observer/libp2p\"" \
  --config "patch.\"https://github.com/libp2p/rust-libp2p\".libp2p-mplex.path=\"$observer/muxers/mplex\""
```

This build captures compressed publish copies at decoded handler delivery
before deduplication and per-recipient TX after outbound queue acceptance.
Partial-column body and metadata use their existing wire lengths and presence.
The patch preserves negotiated wire formats and gossip decisions.

## Export health

The exporter uses a bounded nonblocking queue and a response-aware OTLP
transport. `pq_measurement_export_errors_total` counts observed failed export
calls. The per-event generated and dropped counters count logical records,
and the rejected counter counts rejected submissions.
`pq_measurement_export_unconfirmed_total` counts receiver-acknowledged records
whose durability has yet to be confirmed. Each context counts at most its
first acknowledgement. Context reannouncements retain the same record identity
and never add generated records. Correlation evictions and pre-record
observation losses have separate series.

The private Prometheus endpoint of each emitting BN and VC exposes these counters.
For native exporter replay, run the `eth_telemetry` tests with
`ETH_TELEMETRY_ORBIT_CAPTURE_DIR` set to a local directory. The loopback collector
saves the individual LogsService protobuf requests and their decoded log records.
