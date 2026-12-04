# Common Ethereum telemetry events — PQ and CL families

This crate exports `eth.telemetry/0.6` using the OpenTelemetry Logs SDK and OTLP protobuf types. It instruments existing work; enabling it adds no subnet subscriptions or synthetic validator duties. Ordinary logs, general tracing and local observation-node experiments remain independent.

## Enable collection

Configure the environment and add `--telemetry-events=pq` to the normal beacon-node **and** validator-client commands:

```sh
export OTEL_EXPORTER_OTLP_LOGS_ENDPOINT=http://otel-collector:4317
export OTEL_EXPORTER_OTLP_LOGS_PROTOCOL=grpc
export OTEL_RESOURCE_ATTRIBUTES=eth.node.id=lighthouse-1
export OTEL_SERVICE_NAME=lighthouse-bn
# lighthouse bn ... --telemetry-events=pq
# For the associated VC, use OTEL_SERVICE_NAME=lighthouse-vc and the same eth.node.id.
```

The beacon node accepts `pq`, `cl`, or `pq,cl`. The validator client accepts `pq`; CL object hooks live in the beacon node. Each selector enables only its family, and CL-only collection does not emit PQ context, events or traffic buckets. Selectors are case-sensitive and comma-separated without whitespace; `pq,pq` is idempotent, while empty/unknown selectors, wildcards and repeated option occurrences are rejected. Omit the option to disable measurement hooks and export. `OTEL_*` variables alone do not enable these hooks. Do not turn on `--telemetry-collector-url` just to collect events: that option enables the separate trace signal.

`eth.node.id` is a stable operator-assigned logical node identity shared by its associated BN/VC. It is required when events are enabled. `service.name` uses `OTEL_SERVICE_NAME` or the role default `lighthouse-bn`/`lighthouse-vc`. A fresh per-process UUID is generated at startup as `service.instance.id`; a configured static value cannot override it. Associated BN/VC processes have distinct instance UUIDs.

Transport uses standard `OTEL_EXPORTER_OTLP_LOGS_*` settings with general `OTEL_EXPORTER_OTLP_*` fallback. A signal-specific HTTP/protobuf endpoint includes `/v1/logs`; a general HTTP endpoint is a base URL with normal signal path derivation. Headers, timeout, compression and TLS settings are deployment configuration; never put credentials in an endpoint URL. The environment settings and supported features are validated before starting the node. An unavailable collector must not prevent startup or block duties. The transport and configuration tests exercise the supported settings.

The exporter supports `grpc` (default) and `http/protobuf`, standard auth headers, millisecond timeouts, HTTPS trust certificates and paired client certificate/key files. Signal-specific settings take precedence over general OTLP settings. Empty values are treated as unset. An unset compression setting sends uncompressed requests. Set `gzip` to compress gRPC requests. gRPC acknowledgements use identity encoding so the pinned Tonic decoder can bound their size. HTTP requests use uncompressed protobuf and accept gzip responses. Use a Collector if the deployment requires durable buffering or data retries.

`PQ_MEASUREMENT_HARDWARE_REF` may name deployment metadata describing CPU model, CPU allocation/quota/affinity, memory limit and native/emulated execution. If omitted, the exported context declares that metadata unavailable. `metrics_node_ref=deployment:<eth.node.id>` must map to host/Prometheus/Xatu selectors and validity intervals, including clock synchronization/offset/error before cross-node wall-clock intervals are interpreted.

The separate `--pq-measurement` and `--pq-timing-output` options enable local observer experiments. They are not required by the common event exporter. Optional bounded HTTP telemetry metadata correlates actual VC duties with BN operations/publication; successful HTTP submission alone never counts as network publication.

## Event representation

LogRecord EventName identifies each `pq.*` event. Generic metadata uses `eth.telemetry.schema_version`, `eth.telemetry.event_seq`, `eth.telemetry.context_id` and `eth.telemetry.mode` attributes. Each top-level payload field is a `pq.<field>` or `eth.cl.<field>` attribute; timing/reference/workload maps and ordered arrays retain their structure. Body is absent or display text only. The resource identifies `eth.node.id`, `service.name` and `service.instance.id`. No ordinary logging bridge or global trace provider is installed by this crate.

The normalized JSON representation used in fixtures retains `data` and `process_id` for schema/correlation checks; `data` is not the OTLP Body, and `process_id` is the same UUID as `service.instance.id`. Preserve exact decimal-string nanoseconds and nested process-qualified references. A referenced process need not be the emitting process.

Version 0.6 adds typed transport-native aggregate messages and per-transport PQ context. The GossipSub producer records the complete-object handoff, queue disposition, native invocation, first accepted peer dispatch and API result independently. CL lifecycle payloads and existing bandwidth counters retain their semantics. Deploy receiver support for both wire versions before upgrading producers.

Version 0.5 replaces the processing and publication terminal fields with explicit submission, admission, result and closure evidence (see the 0.5 section below). Version 0.4 separated nominal publication targets from actual duty abandonment cutoffs and removed `late`. Version 0.3 added required decoded aggregate metadata and bounded signer bitlists to the 0.2 event contract. The envelope layout, flags and transport settings are unchanged, but the strict schema is versioned incompatibly; route by the declared version and do not relabel old records. The earlier 0.2 transition replaced the 0.1 structured Body mapping and old PQ endpoint flags. There is no dual-format exporter.

On the Waggle branch, the PQ aggregate topic uses the native slot, aggregator index and unsigned header root. Readiness is captured before forwarding at the retention of the last required validated index. A separate complete receipt follows reconstruction. Expiry, eviction, local takeover, terminal assembly failure and graceful topic closure produce incomplete records. Abrupt task loss is reported through observation health when tracker state is dropped.

Waggle progress selects one sixteenth of native remote trackers by stable node identity and the native object ID, with at most 256 active arrays. The array uses microsecond offsets and preserves simultaneous arrivals and trackers that retained no pieces. The existing bandwidth selector enables cumulative Waggle field and entry counters at decoded stream receive and accepted peer queue transmit. The aggregate GossipSub bandwidth descriptor follows the configured fork topics.

## Aggregate metadata and validation boundaries

First receipt is emitted before SSZ decode and contains identity/timing only. Successful decode enriches bounded correlation state before the message reaches upper-network/sync/queue gates. Processing summaries retain the decoded metadata even when later validation rejects, ignores, defers or drops the aggregate. Malformed and never-decoded inputs remain explicit; lost enrichment is an explicit field-level gap, never fabricated zero counts. Reprocessing retains the original receipt reference and immutable metadata, but resets state-dependent committee context.

`vote.aggregation_bits` uses canonical SSZ Bitlist bytes including its delimiter, lowercase hex, and the original logical length. At most 2,048 data bits (257 bytes) are serialized for telemetry; longer decoded lists report `limit_exceeded`, never a prefix. Popcount excludes the delimiter. The complete original AttestationData root retains the payload-vote/index field; committee index comes from exactly one committee bit. Zero/multiple committee bits are explicitly invalid metadata, not the first selected committee.

The synchronous verifier supplies actual committee length before later checks can reject it. Its cloned/possibly advanced state does not expose a guaranteed matching cached state root, so `state_root` is `not_exposed`; no unrelated head root or full-state hash is substituted. Publication hooks have not consulted a committee and report `not_checked`. Resolve assignment equality separately before unioning positions across reorgs/clients. Decoded claims are not verified votes, and historical `usable` insertion is not continued current-block eligibility.

Full-object size is the already available uncompressed gossip buffer length; proof size is its existing byte-string length. Publication compressed size comes from the existing outbound transform's actual output, including retries. Receipt-side compressed size is not exposed at the application receipt hook and stays explicitly unavailable. No recompression or proof serialization is added for metadata.

Validation `started`/`finished` surround the entire aggregate verifier, including its cheap early checks, state/committee checks, XMSS/proof verification and final observed-cache checks. Decode and queue waiting precede `started` and remain visible in receipt-to-start/usable. Single verification includes SSE registration before `finished`; the PQ batch path stamps each individual verifier before batch SSE registration, as declared in context. Pool insertion follows validation and has its own `usable` stamp.

Native proving `backend_finished` is the return of `lean_vm::aggregate`, before output-claim equality/serialization. Operation `ready` is later: after the existing committee/proposal policy and installation. Proposal readiness includes final verification and applicable reorg credit checks. Production committee policy trusts backend output claims; observer experiments additionally verify output. These are distinct intervals, not omitted validation disguised as readiness.

## Export and loss behavior

Admission and correlation state are bounded. By default, the application queue holds 2,048 records, event payloads have a 64 KiB bound plus a nesting bound, and export batches hold at most 32 records. Queue exhaustion and invalid/oversized records are dropped and counted; validator duties never wait for export. Required attributes must not be silently truncated by SDK limits.

The Logs SDK provider feeds a bounded accounting processor. A single background worker uses the OpenTelemetry protobuf transformer and sends one request per event family. It reads OTLP acknowledgements through the generated gRPC client or the HTTP protobuf client. The export timeout covers the response, and responses are limited to 4 MiB. An empty HTTP 200 body decodes to the default protobuf response.

A valid partial response supplies an aggregate rejection count for its family. The worker discards that many records, counts the remainder as acknowledged and proceeds to other families. The response carries no rejected identities. A partial response with a warning and zero rejections acknowledges the whole request and increments the warning counter. Each data request is attempted once. A malformed response or a non-outage status error discards that family and leaves the other groups eligible for export. A timeout, connection failure or overload status ends the flush early and counts the remaining groups as locally discarded. A missing or invalid acknowledgement leaves the corresponding remote outcome uncertain.

Immutable context has its own single-record request. The worker attempts it at startup. An initial outage is retried on the flush cadence. An explicit rejection ends the current request. A later data batch can announce the same context again with the original payload and `(process_id,event_seq)`. This also happens after failed data exports. Data requires at least one context acknowledgement in the process lifetime. A rejected reannouncement leaves an earlier acknowledgement valid. Rejection attempts count immediately, and the retained logical context counts as dropped once when the worker exits if it received no acknowledgement. Ingestion still needs durable context retention and out-of-order reference handling.

These process-cumulative counters are exposed through Lighthouse's existing Prometheus registry:

| Metric | Meaning |
| --- | --- |
| `pq_measurement_generated_total{event}` | Logical records created before queue admission. Each process creates one immutable context per enabled family. |
| `pq_measurement_dropped_total{event}` | Logical records discarded at admission, abandoned locally after export failure, or rejected in a valid acknowledgement. Context has one terminal drop if it exits without an acknowledgement. |
| `pq_measurement_export_unconfirmed_total{event}` | Data submissions acknowledged without a reported rejection, plus the first context acknowledgement. Durable storage remains unconfirmed. |
| `pq_measurement_export_rejected_total{event}` | Record submissions explicitly rejected in valid partial responses. Data rejections already contribute to logical drops. Context rejections count every attempt, including reannouncements. |
| `pq_measurement_export_errors_total` | Failed calls from transport/status errors, deadlines or malformed acknowledgements. Each failed call counts once. Valid partial responses and groups skipped after an earlier failure leave this counter unchanged. |
| `pq_measurement_export_warnings_total` | Successful calls containing a warning and zero rejected records. |
| `pq_measurement_summary_evictions_total{event}` | Legacy correlation/summary accounting, including failed hooks, suppressed fallbacks and removal of old correlation entries. |
| `pq_measurement_gossip_correlation_events_total{reason,hook}` | Gossip-specific breakdown with `lock_contention`, `lock_poisoned`, `fallback_suppressed`, `open_eviction`, or `closed_eviction`. Hook labels are fixed call sites. |

Enable the existing private metrics endpoint for each emitting BN or VC and collect it with Prometheus. Export health series initialize for the fixed event registry when the recorder starts. A family with no production hook, such as Lighthouse's `pq.validation_batch`, can therefore appear at zero. Use per-process counter deltas and preserve scrape gaps and resets. At upgrade, the unconfirmed counter switches from whole successful SDK calls to acknowledged data records after subtracting explicit rejections. Collector, output and storage metrics remain necessary to evaluate delivery.

Gossip hooks retain nonblocking `try_lock` access to a bounded 16,384-message correlation map. Receipt insertion and terminal claiming/snapshotting happen under that lock; event construction, SDK conversion and queue admission happen after releasing it. Original boundary timestamps and attempt references are preserved. A terminal can therefore be exported before its receipt, or a retry before the earlier terminal: join by process/attempt references and boundary times, not export order. Each attempt is closed before export, including when the export queue rejects its record.

Terminal snapshots share immutable decoded metadata with the retained receipt; copying that metadata into event JSON happens after unlocking. Replaced metadata is also released after unlocking. Handoff message lookup captures the topic under the lock and constructs its JSON afterward. These shorten critical sections without changing hook boundaries or eliminating contention losses.

The new diagnostic counter supplements the existing counters without redefining their totals. `lock_contention` counts failed hook observations, including intermediate boundaries and lookups; `fallback_suppressed` counts cleanup that cannot safely infer an outcome after observation loss. Both may count the same missing logical summary. `open_eviction` and `closed_eviction` distinguish unfinished attempts from routine removal of retained closed entries. Neither eviction implies the previously exported receipt was lost. Loss remains possible; measure the deployed before/after rate before claiming an improvement in collection completeness.


On normal shutdown, Lighthouse signals producers to stop and allows up to five seconds for tracked producer cleanup, including completed traffic windows and native work. It then gives the recorder/exporter up to three seconds to drain before runtime teardown. Timeout is explicit and bounded; unfinished work remains unknown. Measurement-disabled nodes do not allocate producer tracking.

## Validation batches and traffic

Context declares `hooks.validation_batching` and the actual batch hook/API or limitation. A queue/export batch is not a validation batch. Lighthouse's PQ validation path performs individually timed per-aggregate verification, so production does not emit `pq.validation_batch`; that event remains in the shared contract for clients using real inseparable batch verification. VC context declares it not applicable. Synthetic fixtures exercise the shared schema without pretending those batches occurred on a live node.

Complete-copy hooks count decoded RX payload copies before behavior filtering/deduplication and TX copies after successful per-peer queue admission. RX includes decoder-delivered invalid entries and empty payloads; pre-attribution whole-frame failures are outside this scope. TX forwarding/retries count per successful queue handoff even if later delivery fails. These are compressed payload-copy counts, not NIC bytes or confirmed delivery.

The observer captures one paired UTC/monotonic anchor; nominal traffic boundaries use that fixed offset rather than claiming actual timer wakeup samples. Ten fixed 100 ms buckets form one one-second event per aggregate topic. Full observed empty windows emit zeros; incomplete observation/overflow produces explicit unknown buckets. Callback-driven window advancement handles late timers, while bounded catch-up and retention prevent unbounded work. Shutdown emits completed windows only. The network task owns both callbacks and collection; callbacks do not hash, recompress, serialize events or wait for export. Omitting `--telemetry-events` installs no observer or timer.

## Tests

```sh
cargo check -p pq_measurement
PQ_MEASUREMENT_TEST_CAPTURE=/tmp/pq-export.json \
PQ_MEASUREMENT_HOOK_CAPTURE=/tmp/pq-hooks.json \
cargo test -p pq_measurement --lib
```

Collector tests bind an ephemeral loopback TCP port. They exercise gRPC/gzip and HTTP/protobuf, authentication headers, mixed and full rejection, zero-rejection warnings, malformed or oversized acknowledgements, status failures, cancellation, timeout and context reannouncement. They also cover bounded queues, stalled-collector shutdown, restart IDs, clocks and traffic-bucket accounting. They also check that ambient trace/suppression context cannot sample these events and ordinary tracing logs are not exported. The global lifecycle test includes deterministic paused-emission interleavings, receipt/completion deduplication, retries, uncertain fallbacks, open/closed eviction and full-export-queue rejection. It exercises actual instrumentation helpers with synthetic inputs; it does not run real proofs or certify cross-client interoperability.

To validate reconstructed captures independently, install `jsonschema` in a test virtual environment and run from this crate's directory:

```sh
python tests/validate_capture.py /tmp/pq-export.json /tmp/pq-hooks.json
```

The schema, examples and metadata conformance cases in `tests/fixtures` are copied from `ethDreamer/pq-measurement-spec` commit `2644078e0afb5e9f3d5de3f77cbd3767ea3882a4` (wire 0.6, registry 0.12.0). All published examples are also round-tripped losslessly through the OTLP mapping in the Rust tests. Hook tests check successful, rejected, deferred, cancelled, committee, multi-call, backend-failure and reusable/hybrid paths. The copied `tests/metadata.py` and `tests/lifecycle.py` checkers additionally validates canonical bitlist arithmetic and observed receipt/reprocessing metadata joins; missing references remain reported gaps. Networking unit tests exercise extraction from actual PQ attestation types, including invalid committee selections and the export bound. Source-hook coverage still needs a live pilot with normal host metrics and exporter-off/on comparisons.

With the specification's Weaver 0.28.0 live-check receiver running, send all ten event families through this crate's production OTLP export path:

```sh
PQ_MEASUREMENT_WEAVER_ENDPOINT=http://127.0.0.1:4317 \
cargo test -p pq_measurement export_sdk_events_to_weaver -- --ignored --nocapture
```

Weaver validates event/resource names and outer attribute types/required fields. Nested payload invariants and lifecycle behavior still require the JSON schema and Rust tests. Shared validation-batch fixtures test format support; they are not evidence of a production batch hook.

A separately invoked release microbenchmark measures the disabled lookup and enabled timestamp/JSON/reference/enqueue path:

```sh
cargo test -p pq_measurement --release measure_hook_path_overhead -- --ignored --nocapture
cargo test -p pq_measurement --release measure_complete_copy_callback_overhead -- --ignored --nocapture
```

It deliberately excludes background serialization/export, real proving, and full-node concurrency. It is a hook-cost check, not a production throughput or overhead guarantee.

## Fallback-node ambiguity

The optional bounded `x-lighthouse-pq-measurement` HTTP header carries duty references over existing VC/BN requests. Committee subscriptions carry the owner before proving starts; proposer preparation and aggregate submissions carry the same references. The BN records the real libp2p result against that owner. Invalid or oversized metadata does not fail the duty request, and overflow is counted as measurement loss. A header received after work was admitted cannot rewrite that operation's historical owner.

A VC HTTP timeout does not prove publication failed: the first BN may have published before its response was lost. A fallback BN can then independently publish or suppress an already-covered aggregate. Consequently, different BNs can report different terminal observations for the same duty reference. Preserve their emitting process IDs and source timestamps; flag the duty as multiply observed or ambiguous rather than choosing a global order or counting it as several duties. No global completion ordering or cross-BN exactly-once guarantee is claimed.

VC signing failures are attributed only after normal stream completion, to requested validator identities that never yielded a signed output. Successfully signed identities are removed before HTTP submission, so publication timeouts are not misclassified as signing failures. Interrupted streams remain unknown. Duty changes are closed by the VC only before the old publication cutoff; a later refresh must not invent another outcome for a possibly published duty.

The BN can explicitly report coverage suppression after the scheduled broadcast instant. It matches the retained vote slot, committee and validator identity, independently of the future-duty lookup used for preparation, and closes that revision only once.

The proposal service records known failures before block submission: VRF/signing failures, exhausted block-fetch attempts, invalid returned block/envelope pairs, removed signing keys and expired duty notifications. Block-publication HTTP errors and errors publishing a later execution envelope do not retroactively turn a potentially published proposal into a failure.

## CL block and signed-envelope timing

The `cl` selector implements the common CL contract at measurement-spec commit
`efdd060bd5814c10c31f2d1bef6e9a2e7fa8843c` (registry 0.10.0). It adds `eth.cl.context`,
`eth.cl.object_publication`, `eth.cl.object_received`, `eth.cl.object_processed` and
`eth.cl.object_stage`
under shared wire schema `eth.telemetry/0.5`. CL and PQ share one exporter,
process UUID, monotonic origin, sequence, queue and health counters. Separate immutable
contexts have independent acknowledgement/reannouncement state. Deploy a receiver
supporting these names before enabling `--telemetry-events=pq,cl`.

Publication handoff is captured before the HTTP API/network-processor channel send.
The `invoked` and `result.at` points surround the actual libp2p publication, including its
failure result. Channel admission alone is never publication success. API submissions
are `api_submission` by default. Operators may set resource attribute
`eth.cl.producer.ref=deployment:<known-producer-association>` only when deployment
metadata establishes that all applicable API submissions originate with that configured
producer. This marks them `originator`; it does not authenticate arbitrary API clients.
Do not set it on shared/relay APIs. Internal sends and cache retries are `republication`.
A cache retry has an existing gossip identity but unavailable decoded object metadata;
it is not decoded or rehashed just for telemetry.

Receipts cover complete gossip-delivered beacon blocks and signed Gloas/PQ envelopes,
after libp2p decompression/deduplication and before SSZ decoding or application validation.
Decode boundaries include failed decoding. Application processor guards preserve the
initial attempt across queue waits and close discarded futures. Validation starts before
the public chain verifier and finishes at the final observed gossip verdict, including
local acceptance gates; a retry which has no further verdict retains the verifier return.
The dependency scheduler decides whether to retain an envelope. It starts a fresh
retry summary when it presents work to the ready-work channel, keeping the original
receipt. A retained item that never reaches dispatch has no retry summary.
The original gossip attempt remains separate from subsequent RPC sync/import work.

Native `object_stage` results cover block/envelope import after fork-choice/store commit
and release of the import lock, before notifications; errors are observed outside those
locks. Known finalized-ancestry and weak-subjectivity conflicts report `error/invalid_object`.
Receiver support for this additive reason requires the cross-client conformance update.
Cached imports emit no new successful stage. Envelope execution preserves the
logical `newPayload` VALID/INVALID/SYNCING/ACCEPTED result before optimistic enum
collapse, actual RPC errors/timeouts, and cancellation of the owning execution future.
Precomputed optimistic results and no-EL configurations generate no execution result.
No later FCU verdict is inferred. Context declares no-EL execution not applicable.

Envelope DA is the pending payload cache's first actual availability decision. This is
post-EL and covers envelope-first, data-first, late gossip/RPC/engine-fetched columns
and reconstructed columns. Repeated cached availability does not emit a fresh source
time. Invalid individual columns are not terminal envelope failures. This hook does
not expose independent pre-EL DA or the range-sync direct-import DA path. Imports and
actual envelope execution do cover range sync.

Stages require no new pending map: source references are explicitly `not_exposed`
when owning work does not carry an unambiguous receipt/attempt. Analysis joins decoded
identities while retaining ambiguity (signed-envelope roots are not newly hashed).
Stages remain valid after a gossip summary finishes/expires; no timer or exporter
shutdown invents a native result. The summary `readiness_gaps` remain
`not_exposed` (`not_applicable` for block DA/EL); stages are the measurements.
There is no `cl-readiness` alias: `cl` selects all five events.
RPC/API/self receipt paths and partial objects are not claimed as complete gossip receipts.
Object roots use existing verification outputs; roots unavailable at the earlier hook are
explicitly missing. No extra object hashing, serialization of proof bytes, subscriptions
or consensus work is introduced. Builder indices are decimal strings, including the
uint64 self-build sentinel. Clock values use the source APIs' nanosecond representation;
this does not assert nanosecond physical accuracy. Cross-host delays still require
external clock-quality and deployment-identity information.

The recorder uses nonblocking locks, at most 4,096 receipt keys and 4,096 combined
pending processing/publication summaries. Summaries expire after two slot durations;
dedup state expires after 64 slot durations. Losses increment the bounded existing
`pq_measurement_summary_evictions_total{event="eth.cl.…"}` vocabulary. In-flight summaries spanning a lost lifecycle-hook lock acquisition are conservatively counted as
observation loss instead of claiming missing boundaries were never reached. A busy
maintenance sweep is postponed without invalidating summaries. Completed processing
and publication guards share a terminal flag, so dropping old queued guards does not
reacquire the registry or cancel a later retry. Lookup, mutation and terminal claim use
one nonblocking registry acquisition; export happens after releasing it.

`pq_measurement_cl_correlation_events_total{reason,hook}` distinguishes fixed-label
`lock_contention`, `lock_poisoned`, `maintenance_skipped`, `epoch_suppressed`,
`incomplete_accepted` and `capacity` observations. These count hook observations,
not unique missing records; do not add them to exporter-drop totals or infer a
specific missing receipt from aggregate counters. Maintenance skips are not losses.
Incomplete successful observations never become fabricated successful timings.
Shutdown closes pending observations before the bounded shared exporter drain.
Consumers must report unresolved joins and health gaps instead of silently dropping them.

The recorder tests generate a real OTLP loopback capture for both kinds, including
failed decode, deferred retry, cancelled/expired work, publication failures, and the
self-build builder sentinel. `tests/cl_metadata.py` and fixtures mirror the pinned
specification; `tests/validate_capture.py` validates both families.

Native readiness acceptance tests (run the global-observer cache test alone):

```sh
cargo test --locked --release -p beacon_chain --features spec-minimal --test cl_readiness
PQ_CL_TEST_DELAY_DA=1 cargo test --locked -p beacon_chain --lib cl_native_readiness_resolver_orders_and_cached_replay -- --ignored
cargo test --locked -p beacon_chain --lib logical_execution_statuses_are_not_collapsed
cargo test --locked -p execution_layer --lib native_rpc_timeout_is_preserved_through_engine_error
```

The optional DA delay holds a real last RPC column for 25 seconds. The dedicated
`cl_readiness` test binary isolates its global observer from other chain tests; set
`PQ_CL_NATIVE_TEST_ENDPOINT` to a local gRPC OTLP receiver to capture its real block,
optimistic envelope import, subsequent VALID and rejected EL results. This is an
integration harness, not evidence of a deployed devnet canary. The cache acceptance
test is ignored by the general unit suite because it installs that same process-wide
observer and must run in isolation.

### Optional individual vote timing

Use either selector on the beacon node, or use both with independently configured slot lists:

```sh
lighthouse bn ... --telemetry-events=cl-ptc,cl-attestation \
    --telemetry-ptc-slots=6,10,18,26 --telemetry-attestation-slots=4,8,16,24
```

Each list contains distinct zero-based decimal positions in the configured epoch. Omit a
list to capture all slots for that enabled profile. Both default to disabled. Each profile
publishes a separate context with its effective list. Sampling uses the object's signed
slot, including when delivery occurs in a later epoch. Attestation subscription history
covers the effective native membership throughout the epoch.

Publications capture the beacon node's outbound handoff and the actual GossipSub return.
Generic submissions record unknown producer evidence. Receipts use the actual native
GossipSub topic and message ID. The captured clock pair precedes inline SSZ decoding, the
validation queue and the aggregator-only filter. Signed vote roots, pre-Electra individual
attestations and non-GossipSub receive paths are outside this implementation's coverage.

Deploy an ingestion version that supports registry 0.16.0 vote contexts and
`eth.cl.attestation_subscription` before enabling these profiles. The observation
queues and receipt pools are bounded. Use exporter loss counters and subscription sequence
gaps when assessing coverage.

## Optional bandwidth profile

On the beacon node, select `--telemetry-events=bandwidth` or
`--telemetry-events=pq,cl,bandwidth`. Validator clients reject `cl` and `bandwidth`.
The profile emits the immutable `eth.cl.traffic_context` event through the OTLP Logs
exporter above and OpenTelemetry counters through the standard OTLP metrics
exporter, without enabling tracing, observer experiments or additional subnet
subscriptions:

| Metric | Unit | Meaning |
| --- | --- | --- |
| `eth.cl.gossip.io` | `By` | Encoded payload bytes at the RX/TX boundary |
| `eth.cl.gossip.messages` | `{message}` | Payload copies or partial units at the same boundary |
| `eth.cl.p2p.stream.io` | `By` | Plaintext bytes read or accepted for writing by P2P mux streams, including protocol selection |
| `eth.cl.p2p.rpc.io` | `By` | Framed consensus Req/Resp bytes crossing those streams after method selection |

These metrics are cumulative and carry `network.io.direction` (`receive`/`transmit`).
The gossip counters also carry `eth.cl.gossip.category` and
`eth.cl.gossip.representation`. The Req/Resp counter adds
`eth.cl.p2p.rpc.method` with the registered method name across protocol versions.
Configure the
metrics exporter with `OTEL_EXPORTER_OTLP_METRICS_*` (general `OTEL_EXPORTER_OTLP_*`
fallback; protocol `grpc` or `http/protobuf`) and the resolution with
`OTEL_METRIC_EXPORT_INTERVAL` (default 60000 ms; pilots use 100). The metrics share
the logs resource: `service.name`, `service.instance.id` (the process UUID) and
`eth.node.id`.

```sh
export OTEL_EXPORTER_OTLP_METRICS_ENDPOINT=http://otel-collector:4317
export OTEL_METRIC_EXPORT_INTERVAL=100
# lighthouse bn ... --telemetry-events=bandwidth
```

Six fixed complete-message categories cover attestations, aggregates, blocks,
envelopes, DA and other recognized CL gossip. When partial columns are configured,
`partial_body` and `partial_metadata` series count actual partial body and metadata
fields. Empty bodies do not count as units; empty-but-present metadata does.
Reassembly does not invent complete received copies. The Rust libp2p dependency
supplies pre-filter decoder callbacks and successful per-peer queue-acceptance
callbacks; failed queue admission contributes nothing, and later expiration does not
subtract accepted copies. Paths absent from the configured forks export no series and
are declared `not_applicable` in the context.

Gossip counts encoded payload copies. Its fork and subnet topic allowlist is built
once and searched without per-copy allocations. The stream counter shares the
libp2p bandwidth counters across TCP/Yamux, optional TCP/Mplex and optional QUIC.
It runs with the bandwidth selector even when Prometheus is disabled. The Req/Resp
wrapper counts each successful read and accepted write below the codec, including
short operations and error response bytes. A later failure leaves transferred bytes
counted. Both counters exclude transport headers, transport retransmissions and
non-stream traffic. Compare levels or differences directly because they overlap.
The payload and stream counters reuse encoded payload sizes and native I/O results.

Selected MeshSub streams and, on Waggle builds, Waggle streams report positive plaintext I/O through
`eth.cl.p2p.protocol.io`. With the bandwidth selector,
`LIGHTHOUSE_TELEMETRY_BANDWIDTH_PARTITION=1` also adds
`eth.cl.p2p.protocol.topic.io` and `eth.cl.p2p.protocol.remainder.io`.
The partition uses the original encoded field spans and includes maintenance,
reference controls, shared framing and explicitly classified remainders. RX bytes
can remain pending until decode, reference resolution or stream abandonment.
Each sample uses one source interval per protocol and direction for the total,
topic and remainder series. If an in-flight update prevents a coherent sample
within the bounded collection attempt, the entire direction is omitted. The
next point retains the cumulative counts and spans the observed gap. Compare
matched, settled cumulative endpoints for exact conservation. A nonzero
capture-loss increment censors attribution for the affected interval. The
partition flag does not enable native object logs. Those have the independent
`LIGHTHOUSE_TELEMETRY_BANDWIDTH_OBJECTS=1` opt-in.

The SDK reads the atomic totals at each export, including idle zeroes. Each point
covers the counter epoch. Consumers difference consecutive points and start a new
epoch when the start time changes. A failed export loses interval resolution, and
the next point retains the cumulative totals. Gossip capture has no bounded handoff
queue, so it omits `eth.cl.gossip.capture.dropped`.
The context is re-emitted at most once per minute. Its optional capabilities and
event family follow [bandwidth registry 0.13.0](https://github.com/ethDreamer/pq-measurement-spec/blob/51beb1f1eec2b21ee5f71b7ff9007c5fa9963c07/spec/bandwidth.md).
The receiver must recognize the expanded context, metrics and typed object
records before enabling the corresponding producer.

### Selected protocol and native object bytes

`eth.cl.p2p.protocol.io` counts positive accepted or delivered plaintext I/O on
selected MeshSub and, in Waggle builds, Waggle substreams. It starts after
protocol selection in either role and includes frame prefixes, protocol control,
and any Waggle subscription exchange. Local writes measure acceptance by the
stream. Queue admission and peer receipt are separate boundaries. FloodSub,
multiplexing, encryption, interface and Engine API bytes remain outside this
metric.

Set `LIGHTHOUSE_TELEMETRY_BANDWIDTH_OBJECTS=1` alongside
`--telemetry-events=bandwidth` on each chosen beacon node to enable
`eth.cl.traffic_object_bytes`. The object observer uses only the bandwidth
selector. It accounts for MeshSub aggregate, payload attestation (PTC),
individual attestation, block, execution payload envelope and full or partial
data-column frames on configured topics. Waggle builds also cover WOOF aggregate
piece entries, including metadata-only entries. Object RX and standalone
GossipSub reference-control object rows are unavailable. Proposer
preferences have no object-row representation in registry 0.13.0.

The logger coalesces prefix deltas for each scoped native key in nominal one-second
windows. Each protocol has up to four live windows, 4,096 rows per window, an
8,192-entry prefixed-write/evidence queue and at most 16 rows per batch.
A bounded loss or clock disturbance censors affected coverage. A seal may be
missing if export or the process ends before the closing record is delivered.
The follow-up horizon is two configured epochs. Verified full and partial
sidecar bindings may map a native key to the same beacon block root, slot and
column index. Partial aliases require a checked one-column-per-subnet mapping
and verified cells. Native byte rows remain available where semantic evidence
is absent.

Native TX rows describe accepted writes for established native keys. An exact
eligible-origin cohort requires a separate inventory of publication handoffs,
including failures and objects with no recipients. PQ publication logs can
identify no-peer handoffs that reached native identity creation. A refused
GossipSub handoff or failure before MessageId creation may leave an unjoinable
handoff. WOOF proof chunking can fail before its publication observer opens a
record. Treat these gaps as incomplete origin coverage. A receive-cache
admission or absent native byte row cannot supply the missing
origin identity. `pq.aggregate_traffic` retains its independent collector
when `pq` is selected.

Traffic configuration is immutable for the process lifetime. Configured future forks
are included in the initial mapping; changing static networking configuration
requires node restart. Deployment/subscription references (`eth.deployment.ref` and
`eth.subscription_config.ref` in `OTEL_RESOURCE_ATTRIBUTES`) default to `unknown` and
must not be treated as complete cohort metadata.

To check the real hooks against the registry, run `weaver registry live-check` from
the specification repository on port 4317 and drive two in-process gossipsub nodes:

```sh
OTEL_RESOURCE_ATTRIBUTES=eth.node.id=harness-1 \
OTEL_EXPORTER_OTLP_LOGS_ENDPOINT=http://127.0.0.1:4317 \
OTEL_EXPORTER_OTLP_METRICS_ENDPOINT=http://127.0.0.1:4317 \
OTEL_METRIC_EXPORT_INTERVAL=100 \
cargo test -p lighthouse_network --test lighthouse_network_tests gossip_metrics_from_real_hooks -- --ignored --nocapture
```

Published contract:
<https://github.com/ethDreamer/pq-measurement-spec/blob/main/BANDWIDTH.md>.

## Wire 0.5 lifecycle evidence and rollout

All PQ, CL and traffic-context events declare `eth.telemetry/0.5` (spec
`efdd060bd5814c10c31f2d1bef6e9a2e7fa8843c`, registry 0.10.0). Only 0.5 is emitted.
Gossip metrics, duty, operation, batch, receipt and traffic payloads are unchanged.
The native stage error vocabulary includes `invalid_object` for import and availability. Deploy a receiver supporting 0.5 before upgrading the client; old
receivers may acknowledge and discard unsupported versions. Restart BN/VC to
create new process identities and reannounce contexts. Upgrade communicating
Lighthouse BNs/VCs together: the optional HTTP measurement carrier accepts only
current schedule fields; a mismatched carrier is ignored, never relabelled, and
never affects consensus requests.

`eth.cl.object_published` and `pq.aggregate_published` are now
`eth.cl.object_publication` and `pq.aggregate_publication`. The four summaries carry
`closed.at` (the record's occurrence time) and `closed.cause`. The existing queues
and retention bounds are unchanged. The source boundaries are:

| 0.5 field | Existing source |
| --- | --- |
| PQ `submitted` | Stamp in `send_gossip_aggregate` directly before the beacon-processor `try_send` (scheduler ready-work channel send for a retry). Formerly `queued`; it is now kept when the send is refused. |
| PQ `admission` | `rejected` with `at` taken at the `try_send` error return and reason `queue_full` or `shutdown` (closed channel); the decision `outcome` is then `not_reached`. Admitted attempts have `at` `not_exposed`. Decode failure has admission `not_reached`. Dependency retention or discard resolves the original attempt; only ready work presented for validation opens a retry. |
| PQ `outcome`, `decision_stage`, `reason` | Former `validation_outcome`, `terminal_stage` and `reason`. The pool stage is no longer a decision stage: pool paths report `decision_stage: validation`, `reason: none`. |
| PQ `pool_outcome`, `pool_reason`, `usable` | Unchanged insertion-return hook. Former pool reasons move to `pool_reason`; `usable` is a time only for `inserted`. |
| PQ publication `invoked`, `result` | Former `requested` and `returned`/`outcome`/`reason` around the libp2p call. `result.stage` is always `network`; typed libp2p failures distinguish `no_peers`, `queue_full` and duplicate suppression. |
| CL `submitted` | Stamped in `send_gossip_beacon_block` / `send_gossip_execution_payload(_pq)` directly before the beacon-processor `try_send`, after inline decode (decode-before-queue, so decode points precede it). A deferred envelope retry is stamped before the scheduler's ready-work channel send, after dependency waiting. The former `admitted` stamp (attempt creation, before decode) is no longer exported. |
| CL `admission` | `rejected` with `at` taken at the `try_send` error return and reason `queue_full` or `shutdown`; the decision `outcome` is then `not_reached`. The refusal closes the attempt while the returned error still owns the work, before its guard drops. `accepted` with `at` `not_exposed` after successful send, including work still queued when measurement expires. `not_reached` (with `submitted` `not_reached`) for a decode failure or an attempt that never reached the send. `unknown` only if the queue disposition is unavailable. |
| CL `readiness_gaps` | Former `readiness` snapshot, as static gap markers. |
| CL publication `handoff`, `invoked`, `result` | Unchanged hooks. `result.at` is the former `returned`. |
| `closed.at` | Former `terminal` point, captured where the summary is emitted. |

Closure causes replace the former synthetic outcomes. The existing two-slot CL sweep
closes an unresolved attempt or publication with an `unknown` result and cause
`expired` (formerly `expired/timeout` and `not_observed/timeout`); shutdown closes
them `unknown` with cause `interrupted` (formerly `cancelled` and `failed/cancelled`).
A verifier disposition already saved for the attempt wins and closes `resolved`. A
CL publication dropped before the networking call is a `local` `cancelled` result
whose time is `not_exposed`; dropped after the call without a result it is `unknown`,
`interrupted`. `pending` is never emitted. `error.type` follows the specification's
table exactly: unknown results, expiry and plain cancellation project none, and a
refused admission projects its reason.

Declared gaps:

- No acceptance instant is exposed by `try_send` or the reprocessing queue, so
  `admission.at` is `not_exposed` on every accepted admission.
- The existing two-slot CL sweep measures from the attempt's `submitted` stamp once it
  exists, and before that from the internal, unexported attempt-creation stamp taken at
  delivery. Envelope retries begin as the scheduler submits the ready work. The bound, the
  one-second sweep and the retained state are unchanged.
- The early-block reprocess send and the network-service-to-router hop are not
  separate admissions; only beacon-processor sends that carry an attempt are observed.
- PQ publication has invocation-only coverage: no `handoff`, no `local` stage. The
  HTTP aggregate path shares `publish_network_message` with CL, but the observed
  carrier holds only a CL publication guard and is created only when `cl` is selected.
- PQ summaries are never closed `unknown`, `pending`, `expired` or `interrupted`:
  evicted or contention-lost attempts remain counted losses without a record.
- Every processing summary carries a retained receipt reference; receipt-less
  attempts are not instrumented.
- `readiness_gaps` is fixed at attempt creation; native results are stage events.

## Duty timing

`scheduled_publish_unix_ns` records the nominal target: proposal slot start or the
committee's configured aggregate due time. It is not an abandonment deadline.
Actual accepted publication keeps `published_at`; signed target-relative offsets
can be positive, zero or negative. No `late` flag or hidden tolerance is emitted.

A real `missed_deadline` completion supplies `deadline_unix_ns` and reason
`deadline`. The BN's unattempted committee reservation uses its existing window
end. VC signing/publication expiration uses the next-slot boundary from the same
slot-clock anchor as `DutyValidity`; it does not use the publication target or
observation time. An unavailable UTC mapping leaves the terminal observation
unknown. Proposal preparation expiry alone does not close the proposal duty:
the VC can still publish with an empty/reused result. Existing scheduler actions
and deadline counters are unchanged. All other outcomes omit the cutoff field.
