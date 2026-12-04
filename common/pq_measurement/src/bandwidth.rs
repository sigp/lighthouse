//! Gossip payload copies and P2P stream bytes exported as cumulative OpenTelemetry counters.
//! Hooks add to fixed atomics; the SDK reads them at each `OTEL_METRIC_EXPORT_INTERVAL`.
mod p2p;
pub mod protocol;
pub mod waggle;

pub use p2p::{IoBytes, P2pBandwidth, RpcIo};

use crate::{Mode, Recorder};
use opentelemetry::{
    KeyValue,
    metrics::{Meter, MeterProvider, ObservableCounter},
};
use opentelemetry_otlp::{MetricExporter, WithExportConfig};
use opentelemetry_sdk::{
    Resource,
    metrics::{PeriodicReader, SdkMeterProvider},
};
use serde_json::{Value, json};
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicU64, Ordering},
};

pub const SERIES: usize = 8;
pub const CATEGORIES: [&str; 6] = [
    "attestation",
    "aggregate",
    "beacon_block",
    "execution_payload_envelope",
    "data_availability",
    "other_cl_gossip",
];
const PARTIAL_BODY: usize = 6;
const PARTIAL_METADATA: usize = 7;
const CONTEXT_INTERVAL_NS: u64 = 60_000_000_000;
static GOSSIP: Mutex<Option<Arc<Gossip>>> = Mutex::new(None);

#[derive(Clone, Copy)]
pub enum Direction {
    Rx = 0,
    Tx = 1,
}

pub(crate) async fn shutdown(recorder: &Recorder, timeout: std::time::Duration) -> bool {
    let captures = GOSSIP
        .lock()
        .ok()
        .and_then(|installed| {
            installed
                .as_ref()
                .filter(|gossip| std::ptr::eq(gossip.recorder.as_ref(), recorder))
                .map(|gossip| {
                    gossip
                        .protocols
                        .iter()
                        .filter_map(|protocol| protocol.capture.clone())
                        .collect::<Vec<_>>()
                })
        })
        .unwrap_or_default();
    stop_object_admission(&captures, recorder);
    tokio::time::timeout(timeout, async {
        for capture in captures {
            capture.wait_for_shutdown().await;
        }
    })
    .await
    .is_ok()
}

fn stop_object_admission(captures: &[Arc<protocol::Capture>], recorder: &Recorder) {
    let prepared: Vec<_> = captures
        .iter()
        .filter(|capture| capture.prepare_shutdown())
        .collect();
    if !prepared.is_empty() {
        let (mono, wall) = recorder.source_times();
        for capture in prepared {
            capture.finish_admission(mono, wall);
        }
    }
}

fn category(series: usize) -> &'static str {
    CATEGORIES
        .get(series)
        .copied()
        .unwrap_or("data_availability")
}
fn representation(series: usize) -> &'static str {
    match series {
        PARTIAL_BODY => "partial_body",
        PARTIAL_METADATA => "partial_metadata",
        _ => "complete_payload",
    }
}

pub(crate) fn meter_provider(
    resource: Resource,
) -> Result<
    (
        SdkMeterProvider,
        Option<Arc<protocol::export::ProtocolMetrics>>,
    ),
    String,
> {
    let protocol = [
        "OTEL_EXPORTER_OTLP_METRICS_PROTOCOL",
        "OTEL_EXPORTER_OTLP_PROTOCOL",
    ]
    .into_iter()
    .find_map(|name| std::env::var(name).ok().filter(|v| !v.is_empty()))
    .unwrap_or_else(|| "grpc".into());
    if std::env::var_os("LIGHTHOUSE_TELEMETRY_BANDWIDTH_PARTITION")
        .is_some_and(|value| value == "1")
    {
        let protocol = match protocol.as_str() {
            "grpc" => crate::Protocol::Grpc,
            "http/protobuf" => crate::Protocol::HttpProtobuf,
            _ => return Err("OTLP metrics protocol must be grpc or http/protobuf".into()),
        };
        let snapshots = Arc::new(protocol::export::ProtocolMetrics::default());
        let sender = protocol::export::Sender::from_env(protocol)?;
        let provider = SdkMeterProvider::builder()
            .with_resource(resource)
            .with_reader(
                PeriodicReader::builder(protocol::export::Exporter::new(snapshots.clone(), sender))
                    .build(),
            )
            .build();
        return Ok((provider, Some(snapshots)));
    }
    let builder = MetricExporter::builder();
    let exporter = match protocol.as_str() {
        "grpc" => builder.with_tonic().build(),
        "http/protobuf" => builder
            .with_http()
            .with_protocol(opentelemetry_otlp::Protocol::HttpBinary)
            .build(),
        _ => return Err("OTLP metrics protocol must be grpc or http/protobuf".into()),
    }
    .map_err(|e| format!("OTLP metrics exporter: {e}"))?;
    Ok((
        SdkMeterProvider::builder()
            .with_resource(resource)
            .with_reader(PeriodicReader::builder(exporter).build())
            .build(),
        None,
    ))
}

struct Counts {
    values: [[[AtomicU64; 2]; 2]; SERIES],
    series: Vec<(usize, Direction, [KeyValue; 3])>,
}
impl Counts {
    fn observe(&self, unit: usize, observer: &dyn opentelemetry::metrics::AsyncInstrument<u64>) {
        for (series, direction, attributes) in &self.series {
            if let Some(value) = self
                .values
                .get(*series)
                .and_then(|v| v.get(*direction as usize))
                .and_then(|v| v.get(unit))
            {
                observer.observe(value.load(Ordering::Relaxed), attributes);
            }
        }
    }
}

#[derive(Clone, Copy)]
pub struct AggregateCoverage {
    pub gossipsub: bool,
    pub waggle: bool,
}

struct GossipCoverage {
    partials: bool,
    envelope: bool,
    da: bool,
}

pub struct Gossip {
    recorder: Arc<Recorder>,
    counts: Arc<Counts>,
    enabled: [bool; SERIES],
    context: Value,
    next_context_ns: AtomicU64,
    protocols: Vec<protocol::Protocol>,
    _instruments: Vec<ObservableCounter<u64>>,
}
impl Gossip {
    /// One process-wide instance: the SDK keeps a single value per series, so every network
    /// service in the process shares these counters and the first configuration.
    pub fn install(
        recorder: Arc<Recorder>,
        partials: bool,
        envelope: bool,
        da: bool,
        p2p: P2pBandwidth,
        aggregates: AggregateCoverage,
    ) -> Result<Arc<Self>, String> {
        let mut installed = GOSSIP
            .lock()
            .map_err(|_| "bandwidth metrics lock poisoned")?;
        if let Some(gossip) = installed.as_ref() {
            return Ok(gossip.clone());
        }
        let meter = recorder
            .meter_provider
            .as_ref()
            .ok_or("bandwidth metrics disabled")?
            .meter("lighthouse.eth.telemetry");
        let snapshots = recorder.protocol_metrics.clone();
        let gossip = Self::new(
            recorder,
            &meter,
            GossipCoverage {
                partials,
                envelope,
                da,
            },
            p2p,
            aggregates,
            snapshots.as_deref(),
        )?;
        gossip.emit_context();
        for protocol in &gossip.protocols {
            if let Some(capture) = &protocol.capture {
                protocol::register_alias_capture(capture);
            }
        }
        *installed = Some(gossip.clone());
        Ok(gossip)
    }
    fn new(
        recorder: Arc<Recorder>,
        meter: &Meter,
        coverage: GossipCoverage,
        p2p: P2pBandwidth,
        aggregates: AggregateCoverage,
        snapshots: Option<&protocol::export::ProtocolMetrics>,
    ) -> Result<Arc<Self>, String> {
        let GossipCoverage {
            partials,
            envelope,
            da,
        } = coverage;
        let mut context = recorder
            .bandwidth_context_data
            .clone()
            .ok_or("bandwidth profile disabled")?;
        let enabled = [
            true,
            aggregates.gossipsub,
            true,
            envelope,
            da,
            true,
            partials,
            partials,
        ];
        let count = if partials { SERIES } else { 6 };
        let capability = |on, rx| {
            json!({"status":if on{"observed"}else{"not_applicable"},
            "hook":if !on {"path absent from configured forks"} else if rx {"gossipsub Behaviour HandlerEvent::Message before peer/subscription filters; decoded valid and invalid payloads"} else {"gossipsub Behaviour::send_message after successful per-peer try_push"},
            "dispatch_before_hook":if rx {"connection handler to Behaviour dispatch"}else{"none"}})
        };
        context["descriptors"] = json!(
            enabled
                .iter()
                .take(count)
                .enumerate()
                .map(
                    |(id, on)| json!({"id":id,"category":category(id),"protocol":"gossipsub",
                    "representation":representation(id),"encoding":if id<6 {"snappy"}else{"opaque"},
                    "rx":capability(*on,true),"tx":capability(*on,false)})
                )
                .collect::<Vec<_>>()
        );
        let series = (0..count)
            .filter(|series| enabled[*series])
            .flat_map(|series| {
                [(Direction::Rx, "receive"), (Direction::Tx, "transmit")].map(|(dir, name)| {
                    (
                        series,
                        dir,
                        [
                            KeyValue::new("eth.cl.gossip.category", category(series)),
                            KeyValue::new("eth.cl.gossip.representation", representation(series)),
                            KeyValue::new("network.io.direction", name),
                        ],
                    )
                })
            })
            .collect();
        let counts = Arc::new(Counts {
            values: Default::default(),
            series,
        });
        let (bytes, units) = (counts.clone(), counts.clone());
        let waggle = waggle::WaggleIo::install(meter, &mut context, aggregates.waggle);
        let protocols = p2p.protocols.clone();
        if snapshots.is_none()
            && protocols
                .iter()
                .any(|protocol| protocol.partition.is_some())
        {
            return Err("selected protocol partition requires a coherent metrics exporter".into());
        }
        let instruments = [
            meter
                .u64_observable_counter("eth.cl.gossip.io")
                .with_unit("By")
                .with_description("Encoded gossip payload bytes at the RX/TX boundary")
                .with_callback(move |observer| bytes.observe(0, observer))
                .build(),
            meter
                .u64_observable_counter("eth.cl.gossip.messages")
                .with_unit("{message}")
                .with_description("Gossip payload copies or partial units at the RX/TX boundary")
                .with_callback(move |observer| units.observe(1, observer))
                .build(),
        ]
        .into_iter()
        .chain(p2p.install(meter, &mut context))
        .chain(waggle)
        .collect();
        if !recorder.valid_record_body("eth.cl.traffic_context", &context) {
            return Err("bandwidth context exceeds bounded export limits".into());
        }
        if let Some(snapshots) = snapshots {
            snapshots.install(&protocols);
        }
        Ok(Arc::new(Self {
            next_context_ns: AtomicU64::new(
                recorder.monotonic_ns().saturating_add(CONTEXT_INTERVAL_NS),
            ),
            recorder,
            counts,
            enabled,
            context,
            protocols,
            _instruments: instruments,
        }))
    }
    pub fn protocol(&self, family: protocol::Family) -> Option<protocol::Protocol> {
        self.protocols
            .iter()
            .find(|protocol| protocol.family == family)
            .cloned()
    }

    fn emit_context(&self) {
        self.recorder.emit(
            "eth.cl.traffic_context",
            &self.recorder.point(),
            Mode::Production,
            self.context.clone(),
        );
    }
    /// Count one complete payload copy. The caller resolves the topic to a category index.
    pub fn observe(&self, direction: Direction, series: usize, bytes: usize) {
        if !self.enabled.get(series).copied().unwrap_or(false) {
            return;
        }
        if let Some([io, messages]) = self
            .counts
            .values
            .get(series)
            .and_then(|v| v.get(direction as usize))
        {
            io.fetch_add(bytes as u64, Ordering::Relaxed);
            messages.fetch_add(1, Ordering::Relaxed);
        }
    }
    /// Count one partial-message entry: a nonempty body and a present metadata field are units.
    pub fn observe_parts(
        &self,
        direction: Direction,
        body: Option<usize>,
        metadata: Option<usize>,
    ) {
        if let Some(bytes) = body.filter(|n| *n > 0) {
            self.observe(direction, PARTIAL_BODY, bytes);
        }
        if let Some(bytes) = metadata {
            self.observe(direction, PARTIAL_METADATA, bytes);
        }
    }
    pub fn tick(&self) {
        let now = self.recorder.monotonic_ns();
        let next = self.next_context_ns.load(Ordering::Relaxed);
        if now >= next
            && self
                .next_context_ns
                .compare_exchange(
                    next,
                    now.saturating_add(CONTEXT_INTERVAL_NS),
                    Ordering::Relaxed,
                    Ordering::Relaxed,
                )
                .is_ok()
        {
            self.emit_context();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use opentelemetry_proto::tonic::{
        collector::metrics::v1::ExportMetricsServiceRequest,
        metrics::v1::{AggregationTemporality, metric::Data, number_data_point},
    };
    use opentelemetry_sdk::metrics::{
        InMemoryMetricExporter, InMemoryMetricExporterBuilder, Temporality,
        data::{AggregatedMetrics, MetricData},
    };
    use std::collections::BTreeMap;
    use std::time::Duration;

    type Points = BTreeMap<(String, String, String, String), u64>;

    fn collect(provider: &SdkMeterProvider, exporter: &InMemoryMetricExporter) -> Points {
        provider.force_flush().unwrap();
        let mut points = Points::new();
        for resource in exporter.get_finished_metrics().unwrap() {
            for metric in resource.scope_metrics().flat_map(|s| s.metrics()) {
                let AggregatedMetrics::U64(MetricData::Sum(sum)) = metric.data() else {
                    panic!("{} is not a u64 sum", metric.name());
                };
                assert_eq!(sum.temporality(), Temporality::Cumulative);
                assert!(sum.is_monotonic());
                for point in sum.data_points() {
                    let attribute = |key: &str| {
                        point
                            .attributes()
                            .find(|kv| kv.key.as_str() == key)
                            .unwrap()
                            .value
                            .to_string()
                    };
                    points.insert(
                        (
                            metric.name().to_owned(),
                            attribute("eth.cl.gossip.category"),
                            attribute("eth.cl.gossip.representation"),
                            attribute("network.io.direction"),
                        ),
                        point.value(),
                    );
                }
            }
        }
        exporter.reset();
        points
    }

    fn key(
        metric: &str,
        category: &str,
        representation: &str,
        direction: &str,
    ) -> (String, String, String, String) {
        (
            metric.into(),
            category.into(),
            representation.into(),
            direction.into(),
        )
    }

    #[tokio::test]
    async fn p2p_sdk_exports_exact_cumulative_bytes_and_context() {
        use prost::Message;

        // Canonical method keys from bandwidth_metrics.yaml in registry 0.11.0.
        let rpc = RpcIo::new([
            "status",
            "goodbye",
            "ping",
            "metadata",
            "beacon_blocks_by_range",
            "beacon_blocks_by_root",
            "beacon_blocks_by_head",
            "blob_sidecars_by_range",
            "blob_sidecars_by_root",
            "data_column_sidecars_by_range",
            "data_column_sidecars_by_root",
            "execution_payload_envelopes_by_range",
            "execution_payload_envelopes_by_root",
            "light_client_bootstrap",
            "light_client_optimistic_update",
            "light_client_finality_update",
            "light_client_updates_by_range",
        ]);
        let stream = Arc::new([AtomicU64::new(0), AtomicU64::new(0)]);
        let read_stream = stream.clone();
        let (endpoint, sink, stop) = crate::tests::collector().await;
        let mut cfg = crate::tests::config(&endpoint);
        cfg.pq_enabled = false;
        cfg.bandwidth_context_data = Some(crate::client::bandwidth_context(
            "test-network",
            &format!("0x{:064x}", 1),
            1_800_000_000,
            Duration::from_secs(12),
            "test-commit",
            "unknown",
            "unknown",
        ));
        let recorder = Recorder::start(cfg.clone()).unwrap();
        let exporter = protocol::export::test_support::WireCapture::default();
        let snapshots = Arc::new(protocol::export::ProtocolMetrics::default());
        let provider = SdkMeterProvider::builder()
            .with_resource(crate::transport::resource(&cfg, recorder.process_id()))
            .with_reader(
                PeriodicReader::builder(protocol::export::Exporter::new(
                    snapshots.clone(),
                    exporter.clone(),
                ))
                .build(),
            )
            .build();
        let meter = provider.meter("lighthouse.eth.telemetry");
        use ByteClass::{Remainder as Rest, Topic};
        use protocol::{
            Alias, ByteClass, Category, Family, Key, Kind, Protocol, ReferenceBounds, Remainder,
        };
        let mesh = Protocol::new(
            Family::Gossipsub,
            &recorder,
            Kind::ALL,
            true,
            true,
            120_000_000_000,
        )
        .with_partition(
            [
                Category::Aggregate,
                Category::Ptc,
                Category::ProposerPreferences,
            ],
            Some(ReferenceBounds {
                rx_entries: 4096,
                tx_entries: 1024,
                age_ns: 60_000_000_000,
            }),
        );
        let waggle = Protocol::new(
            Family::Waggle,
            &recorder,
            [Kind::Aggregate],
            true,
            true,
            120_000_000_000,
        )
        .with_partition([Category::Aggregate], None);
        let mesh_capture = mesh.capture.clone().unwrap();
        let waggle_capture = waggle.capture.clone().unwrap();
        let gossip = Gossip::new(
            recorder.clone(),
            &meter,
            GossipCoverage {
                partials: true,
                envelope: true,
                da: true,
            },
            P2pBandwidth {
                stream: Some(Box::new(move || {
                    read_stream
                        .each_ref()
                        .map(|bytes| bytes.load(Ordering::Relaxed))
                })),
                rpc: Some(rpc.clone()),
                protocols: vec![mesh.clone(), waggle.clone()],
            },
            AggregateCoverage {
                gossipsub: true,
                waggle: true,
            },
            Some(&snapshots),
        )
        .unwrap();
        gossip.emit_context();

        let collect = || {
            provider.force_flush().unwrap();
            exporter.take()
        };
        fn p2p_metrics(
            request: &ExportMetricsServiceRequest,
        ) -> impl Iterator<Item = &opentelemetry_proto::tonic::metrics::v1::Metric> {
            request
                .resource_metrics
                .iter()
                .flat_map(|resource| &resource.scope_metrics)
                .flat_map(|scope| &scope.metrics)
                .filter(|metric| metric.name.starts_with("eth.cl.p2p."))
        }
        let idle = collect();
        assert_eq!(p2p_metrics(&idle).count(), 5);
        let large = (1_u64 << 53) + 1;
        stream[0].store(large, Ordering::Relaxed);
        stream[1].store(i64::MAX as u64, Ordering::Relaxed);
        rpc.method(2).unwrap().add(Direction::Rx, 3);
        let mesh_partition = mesh.partition.as_ref().unwrap();
        mesh_partition.record(
            Direction::Tx,
            (large + 14) as usize,
            [
                (Topic(Category::Aggregate), large as usize),
                (Topic(Category::Ptc), 11),
                (Rest(Remainder::SharedFraming), 3),
            ],
        );
        mesh.record_total(Direction::Rx, 31);
        mesh_partition.record(
            Direction::Rx,
            0,
            [(Topic(Category::ProposerPreferences), 13)],
        );
        waggle.record_total(Direction::Rx, 19);
        let waggle_partition = waggle.partition.as_ref().unwrap();
        waggle_partition.record(
            Direction::Rx,
            0,
            [
                (Topic(Category::Aggregate), 11),
                (Rest(Remainder::UncoveredTopic), 8),
            ],
        );
        let waggle_fields = waggle::WaggleIo::active().unwrap();
        waggle_fields.observe(Direction::Rx, 11, 0, 48);
        waggle_fields.observe(Direction::Rx, 0, 3, 48);
        waggle_fields.observe(Direction::Tx, 13, 5, 48);
        let transferred = collect();
        mesh_partition.record(Direction::Rx, 0, [(Rest(Remainder::UnclassifiedIo), 18)]);
        let settled = collect();
        protocol::export::test_support::check_partition_times(&transferred);
        protocol::export::test_support::check_partition_times(&settled);
        for (name, expected_len, expected_keys, expected_values) in [
            (
                "eth.cl.p2p.stream.io",
                2,
                &["network.io.direction"][..],
                &[large as i64, i64::MAX][..],
            ),
            (
                "eth.cl.p2p.rpc.io",
                34,
                &["eth.cl.p2p.rpc.method", "network.io.direction"],
                &[3],
            ),
            (
                "eth.cl.p2p.protocol.io",
                4,
                &["eth.cl.p2p.protocol.family", "network.io.direction"],
                &[19, 31, (large + 14) as i64],
            ),
            (
                "eth.cl.p2p.protocol.topic.io",
                8,
                &[
                    "eth.cl.p2p.protocol.category",
                    "eth.cl.p2p.protocol.family",
                    "network.io.direction",
                ],
                &[11, 11, 13, large as i64],
            ),
            (
                "eth.cl.p2p.protocol.remainder.io",
                28,
                &[
                    "eth.cl.p2p.protocol.family",
                    "eth.cl.p2p.protocol.remainder",
                    "network.io.direction",
                ],
                &[3, 8],
            ),
        ] {
            let initial = p2p_metrics(&idle)
                .find(|metric| metric.name == name)
                .unwrap();
            let next = p2p_metrics(&transferred)
                .find(|metric| metric.name == name)
                .unwrap();
            assert_eq!(next.unit, "By");
            let (Some(Data::Sum(initial)), Some(Data::Sum(next))) = (&initial.data, &next.data)
            else {
                panic!("expected cumulative Sum");
            };
            assert!(next.is_monotonic);
            assert_eq!(
                next.aggregation_temporality,
                AggregationTemporality::Cumulative as i32
            );
            assert_eq!(initial.data_points.len(), expected_len);
            assert_eq!(next.data_points.len(), expected_len);
            for point in &initial.data_points {
                assert_eq!(point.value, Some(number_data_point::Value::AsInt(0)));
            }
            for point in &next.data_points {
                let mut keys: Vec<_> = point
                    .attributes
                    .iter()
                    .map(|attr| attr.key.as_str())
                    .collect();
                keys.sort_unstable();
                assert_eq!(keys, expected_keys);
                let first = initial
                    .data_points
                    .iter()
                    .find(|first| first.attributes == point.attributes)
                    .unwrap();
                assert_eq!(point.start_time_unix_nano, first.start_time_unix_nano);
                assert!(point.start_time_unix_nano > 0);
                assert!(point.time_unix_nano >= first.time_unix_nano);
                assert!(point.time_unix_nano >= point.start_time_unix_nano);
                assert_eq!(point.flags, 0);
            }
            let mut values: Vec<_> = next
                .data_points
                .iter()
                .filter_map(|point| match point.value {
                    Some(number_data_point::Value::AsInt(value)) if value > 0 => Some(value),
                    _ => None,
                })
                .collect();
            values.sort_unstable();
            assert_eq!(values, expected_values);
        }

        for (name, series, expected) in [
            ("eth.cl.waggle.io", 6, &[3, 5, 11, 13, 48, 96][..]),
            ("eth.cl.waggle.messages", 2, &[1, 2][..]),
        ] {
            let metric = |request: &ExportMetricsServiceRequest| {
                request
                    .resource_metrics
                    .iter()
                    .flat_map(|resource| &resource.scope_metrics)
                    .flat_map(|scope| &scope.metrics)
                    .find(|metric| metric.name == name)
                    .unwrap()
                    .data
                    .clone()
            };
            let Some(Data::Sum(initial)) = metric(&idle) else {
                panic!("expected Sum")
            };
            let Some(Data::Sum(next)) = metric(&transferred) else {
                panic!("expected Sum")
            };
            assert_eq!(initial.data_points.len(), series);
            assert!(
                initial
                    .data_points
                    .iter()
                    .all(|point| point.value == Some(number_data_point::Value::AsInt(0)))
            );
            assert!(next.is_monotonic);
            assert_eq!(
                next.aggregation_temporality,
                AggregationTemporality::Cumulative as i32
            );
            let mut values = next
                .data_points
                .iter()
                .map(|point| {
                    assert_eq!(
                        point.start_time_unix_nano,
                        initial.data_points[0].start_time_unix_nano
                    );
                    assert!(point.start_time_unix_nano > 0);
                    match point.value {
                        Some(number_data_point::Value::AsInt(value)) => value,
                        _ => panic!("expected exact signed integer"),
                    }
                })
                .collect::<Vec<_>>();
            values.sort_unstable();
            assert_eq!(values, expected);
        }

        let make_key = |kind, name: &str, id| {
            let topic = format!("/eth2/aabbccdd/{name}/ssz_snappy");
            Key::new(kind, topic.as_bytes(), id).unwrap()
        };
        let aggregate_topic = "beacon_aggregate_and_proof";
        let column_topic = "data_column_sidecar_10";
        let full = make_key(Kind::DataColumnFull, column_topic, &[3; 20]);
        let partial = make_key(Kind::DataColumnPartial, column_topic, &[4; 41]);
        let other_column = make_key(Kind::DataColumnFull, "data_column_sidecar_11", &[5; 20]);
        let aggregate = make_key(Kind::Aggregate, aggregate_topic, &[6; 20]);
        mesh_capture.bytes(aggregate.clone(), [large, 0, 1]);
        mesh_capture.bytes(aggregate, [1, 0, 1]);
        mesh_capture.bytes(full.clone(), [30, 0, 3]);
        mesh_capture.bytes(partial.clone(), [10, 41, 3]);
        mesh_capture.bytes(other_column.clone(), [40, 0, 3]);
        waggle_capture.bytes(
            make_key(Kind::Aggregate, aggregate_topic, &[7; 48]),
            [0, 51, 5],
        );
        tokio::time::sleep(Duration::from_millis(1200)).await;

        for (key, index, partial) in [
            (full, 10, false),
            (partial, 10, true),
            (other_column, 11, false),
        ] {
            mesh_capture.alias(
                key,
                Alias {
                    rule: "da-column-v1",
                    commitment: [7; 32],
                    slot: 1,
                    column_index: Some(index),
                    provenance: "test verified typed sidecar binding",
                    native_binding: partial,
                },
            );
        }
        for (kind, topic) in [
            (Kind::Ptc, "payload_attestation_message"),
            (Kind::Attestation, "beacon_attestation_10"),
            (Kind::BeaconBlock, "beacon_block"),
            (Kind::ExecutionPayloadEnvelope, "execution_payload"),
        ] {
            mesh_capture.bytes(make_key(kind, topic, &[8; 20]), [7, 0, 5]);
        }
        // Allow an aligned interval to close as well as the startup and shutdown tails.
        tokio::time::sleep(Duration::from_millis(1100)).await;
        stop_object_admission(&[mesh_capture.clone(), waggle_capture.clone()], &recorder);
        mesh_capture.wait_for_shutdown().await;
        waggle_capture.wait_for_shutdown().await;

        assert!(recorder.shutdown(Duration::from_secs(2)).await);
        let records = crate::tests::collector_records(&sink);
        assert!(
            records
                .iter()
                .any(|r| r["data"]["seal"]["status"] == "complete")
        );
        let rows: Vec<_> = records
            .iter()
            .filter_map(|row| row["data"]["batch"]["rows"].as_array())
            .flatten()
            .collect();
        assert_eq!(
            rows.iter()
                .filter(|r| r["native_id"] == format!("0x{}", "06".repeat(20)))
                .filter_map(|r| r["bytes"]["data_bytes"].as_u64())
                .sum::<u64>(),
            large + 1,
        );
        assert_eq!(
            rows.iter().filter(|row| row.get("alias").is_some()).count(),
            3
        );
        assert!(rows.iter().any(|r| r["kind"] == "ptc"));
        let context = records
            .iter()
            .find(|row| row["event_name"] == "eth.cl.traffic_context")
            .unwrap();
        assert_eq!(context["data"]["stream_io"]["rx"]["status"], "observed");
        let mesh_rx = &context["data"]["protocol_io"]["gossipsub"]["rx"];
        assert_eq!(
            mesh_rx["partition"]["categories"]["proposer_preferences"],
            "observed"
        );
        assert_eq!(
            mesh_rx["partition"]["categories"]["attestation"],
            "not_applicable"
        );
        assert_eq!(mesh_rx["id_topic_resolution"]["max_entries"], 4096);
        assert_eq!(
            mesh_rx["objects"]["kinds"]["aggregate"]["reference_control"],
            "not_exposed"
        );
        assert_eq!(context["data"]["waggle_io"]["rx"]["status"], "observed");
        assert_eq!(context["data"]["waggle_io"]["tx"]["status"], "observed");
        assert_eq!(
            context["data"]["rpc_io"]["methods"]
                .as_array()
                .unwrap()
                .len(),
            17
        );
        if let Ok(path) = std::env::var("PQ_MEASUREMENT_P2P_CAPTURE_DIR") {
            let path = std::path::Path::new(&path);
            std::fs::write(
                path.join("context.json"),
                serde_json::to_vec_pretty(&[context]).unwrap(),
            )
            .unwrap();
            std::fs::write(
                path.join("records.json"),
                serde_json::to_vec_pretty(&records).unwrap(),
            )
            .unwrap();
            for (index, request) in crate::tests::collector_protobuf(&sink)
                .into_iter()
                .enumerate()
            {
                std::fs::write(path.join(format!("logs-{index}.pb")), request).unwrap();
            }
            std::fs::write(path.join("idle-metrics.pb"), idle.encode_to_vec()).unwrap();
            std::fs::write(
                path.join("transferred-metrics.pb"),
                transferred.encode_to_vec(),
            )
            .unwrap();
            std::fs::write(path.join("settled-metrics.pb"), settled.encode_to_vec()).unwrap();
        }
        let _ = stop.send(());
    }

    #[tokio::test]
    async fn cumulative_counters_cover_only_observed_series() {
        let (endpoint, sink, stop) = crate::tests::collector().await;
        let mut cfg = crate::tests::config(&endpoint);
        cfg.pq_enabled = false;
        // The production body, as `client::start_families` builds it.
        cfg.bandwidth_context_data = Some(crate::client::bandwidth_context(
            "test-network",
            &format!("0x{:064x}", 1),
            1_800_000_000,
            std::time::Duration::from_secs(12),
            "test-commit",
            "unknown",
            "unknown",
        ));
        let recorder = Recorder::start(cfg).unwrap();
        let exporter = InMemoryMetricExporterBuilder::new().build();
        let provider = SdkMeterProvider::builder()
            .with_reader(PeriodicReader::builder(exporter.clone()).build())
            .build();
        let gossip = Gossip::new(
            recorder.clone(),
            &provider.meter("test"),
            GossipCoverage {
                partials: true,
                envelope: false,
                da: true,
            },
            P2pBandwidth::default(),
            AggregateCoverage {
                gossipsub: true,
                waggle: false,
            },
            None,
        )
        .unwrap();
        gossip.emit_context();
        gossip.observe(Direction::Rx, 1, 600);
        gossip.observe(Direction::Rx, 1, 400);
        gossip.observe(Direction::Tx, 2, 90_000);
        gossip.observe(Direction::Rx, 3, 5);
        gossip.observe_parts(Direction::Rx, Some(0), Some(0));
        gossip.observe_parts(Direction::Tx, Some(200), Some(3));
        let first = collect(&provider, &exporter);
        assert_eq!(first.len(), 2 * 2 * 7);
        assert!(
            first
                .keys()
                .all(|(_, category, ..)| category != "execution_payload_envelope")
        );
        assert_eq!(
            first[&key(
                "eth.cl.gossip.io",
                "aggregate",
                "complete_payload",
                "receive"
            )],
            1000
        );
        assert_eq!(
            first[&key(
                "eth.cl.gossip.messages",
                "aggregate",
                "complete_payload",
                "receive"
            )],
            2
        );
        assert_eq!(
            first[&key(
                "eth.cl.gossip.io",
                "beacon_block",
                "complete_payload",
                "transmit"
            )],
            90_000
        );
        assert_eq!(
            first[&key(
                "eth.cl.gossip.messages",
                "beacon_block",
                "complete_payload",
                "receive"
            )],
            0
        );
        assert_eq!(
            first[&key(
                "eth.cl.gossip.messages",
                "data_availability",
                "partial_body",
                "receive"
            )],
            0
        );
        assert_eq!(
            first[&key(
                "eth.cl.gossip.messages",
                "data_availability",
                "partial_metadata",
                "receive"
            )],
            1
        );
        assert_eq!(
            first[&key(
                "eth.cl.gossip.io",
                "data_availability",
                "partial_metadata",
                "receive"
            )],
            0
        );
        assert_eq!(
            first[&key(
                "eth.cl.gossip.io",
                "data_availability",
                "partial_body",
                "transmit"
            )],
            200
        );
        assert_eq!(
            first[&key(
                "eth.cl.gossip.io",
                "data_availability",
                "partial_metadata",
                "transmit"
            )],
            3
        );
        gossip.observe(Direction::Rx, 1, 7);
        let second = collect(&provider, &exporter);
        assert_eq!(second.len(), first.len());
        assert_eq!(
            second[&key(
                "eth.cl.gossip.io",
                "aggregate",
                "complete_payload",
                "receive"
            )],
            1007
        );
        assert_eq!(
            second[&key(
                "eth.cl.gossip.messages",
                "aggregate",
                "complete_payload",
                "receive"
            )],
            3
        );
        assert_eq!(
            second[&key(
                "eth.cl.gossip.io",
                "beacon_block",
                "complete_payload",
                "transmit"
            )],
            90_000
        );
        assert!(recorder.shutdown(std::time::Duration::from_secs(2)).await);
        let context = crate::tests::collector_records(&sink)
            .into_iter()
            .find(|r| r["event_name"] == "eth.cl.traffic_context")
            .unwrap();
        let descriptors = context["data"]["descriptors"].as_array().unwrap();
        assert_eq!(descriptors.len(), 8);
        assert_eq!(descriptors[3]["rx"]["status"], "not_applicable");
        assert_eq!(descriptors[6]["representation"], "partial_body");
        assert!(context["data"].get("legacy_aggregate").is_none());
        assert!(context["data"].get("stream_io").is_none());
        assert!(context["data"].get("rpc_io").is_none());
        // Opt-in capture permits external validation against the traffic-context schema.
        if let Ok(path) = std::env::var("PQ_MEASUREMENT_BANDWIDTH_CAPTURE") {
            std::fs::write(path, serde_json::to_vec_pretty(&[&context]).unwrap()).unwrap();
        }
        let _ = stop.send(());
    }
}
