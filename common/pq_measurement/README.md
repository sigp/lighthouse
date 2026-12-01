# Common Ethereum telemetry events — PQ family

This crate exports `eth.telemetry/0.3` using the OpenTelemetry logs SDK/exporters. It instruments existing work; enabling it adds no subnet subscriptions or synthetic validator duties. Ordinary logs, general tracing and local observation-node experiments remain independent.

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

Only `pq` is currently registered. It enables all applicable `pq.*` events. Selectors are case-sensitive and comma-separated without whitespace; `pq,pq` is idempotent, while empty/unknown selectors, wildcards and repeated option occurrences are rejected. Omit the option to disable measurement hooks and export. `OTEL_*` variables alone do not enable these hooks. Do not turn on `--telemetry-collector-url` just to collect events: that option enables the separate trace signal.

`eth.node.id` is a stable operator-assigned logical node identity shared by its associated BN/VC. It is required when events are enabled. `service.name` uses `OTEL_SERVICE_NAME` or the role default `lighthouse-bn`/`lighthouse-vc`. A fresh per-process UUID is generated at startup as `service.instance.id`; a configured static value cannot override it. Associated BN/VC processes have distinct instance UUIDs.

Transport uses standard `OTEL_EXPORTER_OTLP_LOGS_*` settings with general `OTEL_EXPORTER_OTLP_*` fallback. A signal-specific HTTP/protobuf endpoint includes `/v1/logs`; a general HTTP endpoint is a base URL with normal signal path derivation. Headers, timeout, compression and TLS settings are deployment configuration; never put credentials in an endpoint URL. The environment settings and supported features are validated before starting the node. An unavailable collector must not prevent startup or block duties. See the transport module/config tests for the pinned SDK support and fail-closed handling of unsupported settings.

The pinned SDK supports `grpc` (the default) and `http/protobuf`, standard auth headers, millisecond timeouts, HTTPS trust certificates and paired client certificate/key files. Leave compression **unset**, rather than setting it to an empty string or the literal `none`, for uncompressed export: those gRPC settings are explicitly rejected because of the pinned SDK's environment parsing. Other empty standard environment values are treated as unset. `gzip` is supported for gRPC; requesting HTTP/protobuf gzip is an explicit configuration error in this version. Use gRPC gzip or a local Collector when compression is required. Signal-specific settings take precedence over their general OTLP counterparts. Exporter failures are visible and bounded; configure a Collector for durable buffering/retry rather than treating the client queue as persistent storage.

`PQ_MEASUREMENT_HARDWARE_REF` may name deployment metadata describing CPU model, CPU allocation/quota/affinity, memory limit and native/emulated execution. If omitted, the exported context declares that metadata unavailable. `metrics_node_ref=deployment:<eth.node.id>` must map to host/Prometheus/Xatu selectors and validity intervals, including clock synchronization/offset/error before cross-node wall-clock intervals are interpreted.

The separate `--pq-measurement` and `--pq-timing-output` options enable local observer experiments. They are not required by the common event exporter. Optional bounded HTTP telemetry metadata correlates actual VC duties with BN operations/publication; successful HTTP submission alone never counts as network publication.

## Event representation

LogRecord EventName identifies each `pq.*` event. Generic metadata uses `eth.telemetry.schema_version`, `eth.telemetry.event_seq`, `eth.telemetry.context_id` and `eth.telemetry.mode` attributes. Each top-level payload field is a `pq.<field>` attribute; timing/reference/workload maps and ordered arrays retain their structure. Body is absent or display text only. The resource identifies `eth.node.id`, `service.name` and `service.instance.id`. No ordinary logging bridge or global trace provider is installed by this crate.

The normalized JSON representation used in fixtures retains `data` and `process_id` for schema/correlation checks; `data` is not the OTLP Body, and `process_id` is the same UUID as `service.instance.id`. Preserve exact decimal-string nanoseconds and nested process-qualified references. A referenced process need not be the emitting process.

Version 0.3 adds required decoded aggregate metadata and bounded signer bitlists to the 0.2 event contract. The envelope layout, flags and transport settings are unchanged, but the strict schema is versioned incompatibly; route by the declared version and do not relabel old records. The earlier 0.2 transition replaced the 0.1 structured Body mapping and old PQ endpoint flags. There is no dual-format exporter.

## Aggregate metadata and validation boundaries

First receipt is emitted before SSZ decode and contains identity/timing only. Successful decode enriches bounded correlation state before the message reaches upper-network/sync/queue gates. Processing summaries retain the decoded metadata even when later validation rejects, ignores, defers or drops the aggregate. Malformed and never-decoded inputs remain explicit; lost enrichment is an explicit field-level gap, never fabricated zero counts. Reprocessing retains the original receipt reference and immutable metadata, but resets state-dependent committee context.

`vote.aggregation_bits` uses canonical SSZ Bitlist bytes including its delimiter, lowercase hex, and the original logical length. At most 2,048 data bits (257 bytes) are serialized for telemetry; longer decoded lists report `limit_exceeded`, never a prefix. Popcount excludes the delimiter. The complete original AttestationData root retains the payload-vote/index field; committee index comes from exactly one committee bit. Zero/multiple committee bits are explicitly invalid metadata, not the first selected committee.

The synchronous verifier supplies actual committee length before later checks can reject it. Its cloned/possibly advanced state does not expose a guaranteed matching cached state root, so `state_root` is `not_exposed`; no unrelated head root or full-state hash is substituted. Publication hooks have not consulted a committee and report `not_checked`. Resolve assignment equality separately before unioning positions across reorgs/clients. Decoded claims are not verified votes, and historical `usable` insertion is not continued current-block eligibility.

Full-object size is the already available uncompressed gossip buffer length; proof size is its existing byte-string length. Publication compressed size comes from the existing outbound transform's actual output, including retries. Receipt-side compressed size is not exposed at the application receipt hook and stays explicitly unavailable. No recompression or proof serialization is added for metadata.

Validation `started`/`finished` surround the entire aggregate verifier, including its cheap early checks, state/committee checks, XMSS/proof verification and final observed-cache checks. Decode and queue waiting precede `started` and remain visible in receipt-to-start/usable. Single verification includes SSE registration before `finished`; the PQ batch path stamps each individual verifier before batch SSE registration, as declared in context. Pool insertion follows validation and has its own `usable` stamp.

Native proving `backend_finished` is the return of `lean_vm::aggregate`, before output-claim equality/serialization. Operation `ready` is later: after the existing committee/proposal policy and installation. Proposal readiness includes final verification and applicable reorg credit checks. Production committee policy trusts backend output claims; observer experiments additionally verify output. These are distinct intervals, not omitted validation disguised as readiness.

## Export and loss behavior

Admission and correlation state are bounded. By default, the application queue holds 2,048 records, event payloads have a 64 KiB bound plus a nesting bound, and export batches hold at most 32 records. Queue exhaustion and invalid/oversized records are dropped and counted; validator duties never wait for export. Required attributes must not be silently truncated by SDK limits.

The logs provider uses a bounded accounting processor and the standard SDK OTLP transport. This retains per-family queue/record loss accounting that the stock batch processor does not expose. Export work and network timeouts run off the duty path. Immutable context is submitted once at startup, then replayed with its original identity before the next data batch after an observed export failure. Healthy batches and idle ticks do not resend it. A failed initial context submission is retried on the existing flush cadence; shutdown also attempts initial submission if the first timer tick has not run. Ingestion must durably retain contexts and resolve out-of-order references; an SDK-hidden reconnect or partial rejection is not an acknowledged context-delivery signal. Retries never create new event IDs or logical generated counts. Delivery can be out of order; deduplicate `(process_id,event_seq)` and use explicit references.

The pinned OpenTelemetry Rust SDK does not expose LogsService partial-rejection counts to its LogExporter caller. A successful transport submission is therefore **unconfirmed delivery**, not proof that every record was accepted. The exporter reports this limitation separately; collector/router rejection/loss metrics remain necessary. Known queue/shape losses and whole export failures are counted independently. Do not derive an exact accepted count by subtracting only client-known drops from generated events.

These process-cumulative counters are exposed through Lighthouse's existing Prometheus registry:

| Metric | Meaning |
| --- | --- |
| `pq_measurement_generated_total{event}` | Logical records created before queue admission; excludes context replays. |
| `pq_measurement_dropped_total{event}` | Known queue/shape losses and records in whole failed or timed-out export requests. |
| `pq_measurement_export_unconfirmed_total{event}` | Records submitted successfully through an SDK API that does not expose collector partial rejections. Not an accepted-record count. |
| `pq_measurement_summary_evictions_total{event}` | Legacy correlation/summary accounting; includes failed hooks, suppressed fallbacks and removal of old correlation entries (even already exported/closed entries). |
| `pq_measurement_gossip_correlation_events_total{reason,hook}` | Gossip-specific breakdown: `lock_contention`, `lock_poisoned`, `fallback_suppressed`, `open_eviction`, or `closed_eviction`. Hook labels are fixed call sites, never message IDs/topics. |
| `pq_measurement_export_errors_total` | Whole failed export requests visible to the SDK caller. |

Enable the metrics HTTP endpoint separately for Prometheus. Missing completions remain unknown; absence is not success, failure or zero duration.

Gossip hooks retain nonblocking `try_lock` access to a bounded 16,384-message correlation map. Receipt insertion and terminal claiming/snapshotting happen under that lock; event construction, SDK conversion and queue admission happen after releasing it. Original boundary timestamps and attempt references are preserved. A terminal can therefore be exported before its receipt, or a retry before the earlier terminal: join by process/attempt references and boundary times, not export order. Each attempt is closed before export, including when the export queue rejects its record.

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

Collector tests bind an ephemeral loopback TCP port. They test actual SDK gRPC/gzip and HTTP/protobuf exports, authentication headers, failures, recovery and the SDK's partial-rejection visibility limit, plus bounded queues, stalled-collector shutdown, restart IDs, clocks and traffic-bucket accounting. Context tests cover idle ticks, ordinary batches, immediate shutdown and replay ordering/accounting after a failed data export. They also check that ambient trace/suppression context cannot sample these events and ordinary tracing logs are not exported. The global lifecycle test includes deterministic paused-emission interleavings, receipt/completion deduplication, retries, uncertain fallbacks, open/closed eviction and full-export-queue rejection. It exercises actual instrumentation helpers with synthetic inputs; it does not run real proofs or certify cross-client interoperability.

To validate reconstructed captures independently, install `jsonschema` in a test virtual environment and run from this crate's directory:

```sh
python tests/validate_capture.py /tmp/pq-export.json /tmp/pq-hooks.json
```

The schema, examples and metadata conformance cases in `tests/fixtures` are copied from `ethDreamer/pq-measurement-spec` commit `7b06adebb420949ddf2f4b717d95e30d0b353c10`. All published examples are also round-tripped losslessly through the OTLP mapping in the Rust tests. Hook tests check successful, rejected, deferred, cancelled, committee, multi-call, backend-failure and reusable/hybrid paths. The copied `tests/metadata.py` checker additionally validates canonical bitlist arithmetic and observed receipt/reprocessing metadata joins; missing references remain reported gaps. Networking unit tests exercise extraction from actual PQ attestation types, including invalid committee selections and the export bound. Source-hook coverage still needs a live pilot with normal host metrics and exporter-off/on comparisons.

With the specification's Weaver 0.28.0 live-check receiver running, send all ten event families through this crate's actual SDK export path:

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
