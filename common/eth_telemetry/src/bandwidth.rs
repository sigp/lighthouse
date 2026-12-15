//! Gossip payload-copy accounting exported as cumulative `eth.cl.gossip.*` OpenTelemetry counters
//! (`bandwidth` profile). Hooks add to fixed atomics; the SDK reads them at each
//! `OTEL_METRIC_EXPORT_INTERVAL`. Nothing is serialized, compressed or hashed for measurement and
//! no value is inferred from mesh size or publication recipient estimates.
//!
//! Capture cannot lose an increment (lock-free atomics, no queue), so the optional
//! `eth.cl.gossip.capture.dropped` counter is not registered. Metric *export* failures are
//! counted in Prometheus (`pq_measurement_bandwidth_metric_exports_total{result}`); cumulative
//! temporality means a failed export loses resolution, not totals.
mod p2p;
pub use p2p::{IoBytes, P2pBandwidth, RpcIo};

use crate::{Mode, Recorder};
use opentelemetry::{
    KeyValue,
    metrics::{Meter, MeterProvider, ObservableCounter},
};
use opentelemetry_otlp::{MetricExporter, WithExportConfig};
use opentelemetry_sdk::{
    Resource,
    error::OTelSdkResult,
    metrics::{
        PeriodicReader, SdkMeterProvider, Temporality, data::ResourceMetrics,
        exporter::PushMetricExporter,
    },
};
use serde_json::{Value, json};
use std::sync::{
    Arc, LazyLock, Mutex,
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
static EXPORTS: LazyLock<metrics::Result<metrics::IntCounterVec>> = LazyLock::new(|| {
    metrics::try_create_int_counter_vec(
        "pq_measurement_bandwidth_metric_exports_total",
        "OTLP metric export calls of the bandwidth profile by result",
        &["result"],
    )
});

/// Which gossip paths exist and whether the networking library exposes the payload boundaries.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Capability {
    /// The gossipsub payload observers are compiled in and installed. Without them every
    /// descriptor is `not_exposed` and no series is exported: unavailable is never zero.
    pub hooks: bool,
    /// Partial data-column messages are enabled for this node.
    pub partials: bool,
    pub aggregate: bool,
    /// A configured fork has a separately gossiped execution payload envelope.
    pub envelope: bool,
    /// A configured fork has data-column sidecar topics.
    pub da: bool,
}

/// Counts metric export calls by result without touching the exported data.
#[derive(Debug)]
struct CountingExporter<T>(T);
impl<T: PushMetricExporter> PushMetricExporter for CountingExporter<T> {
    async fn export(&self, metrics: &ResourceMetrics) -> OTelSdkResult {
        let result = self.0.export(metrics).await;
        if let Ok(counter) = EXPORTS.as_ref() {
            counter
                .with_label_values(&[if result.is_ok() { "ok" } else { "error" }])
                .inc();
        }
        result
    }
    fn force_flush(&self) -> OTelSdkResult {
        self.0.force_flush()
    }
    fn shutdown_with_timeout(&self, timeout: std::time::Duration) -> OTelSdkResult {
        self.0.shutdown_with_timeout(timeout)
    }
    fn temporality(&self) -> Temporality {
        self.0.temporality()
    }
}

#[derive(Clone, Copy)]
pub enum Direction {
    Rx = 0,
    Tx = 1,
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

pub(crate) fn meter_provider(resource: Resource) -> Result<SdkMeterProvider, String> {
    let protocol = [
        "OTEL_EXPORTER_OTLP_METRICS_PROTOCOL",
        "OTEL_EXPORTER_OTLP_PROTOCOL",
    ]
    .into_iter()
    .find_map(|name| std::env::var(name).ok().filter(|v| !v.is_empty()))
    .unwrap_or_else(|| "grpc".into());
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
    if let Ok(counter) = EXPORTS.as_ref() {
        for result in ["ok", "error"] {
            counter.with_label_values(&[result]).inc_by(0);
        }
    }
    Ok(SdkMeterProvider::builder()
        .with_resource(resource)
        .with_reader(PeriodicReader::builder(CountingExporter(exporter)).build())
        .build())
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

pub struct Gossip {
    recorder: Arc<Recorder>,
    counts: Arc<Counts>,
    enabled: [bool; SERIES],
    context: Value,
    next_context_ns: AtomicU64,
    _instruments: Vec<ObservableCounter<u64>>,
}
impl Gossip {
    /// One process-wide instance: the SDK keeps a single value per series, so every network
    /// service in the process shares these counters and the first configuration. Requires an
    /// entered Tokio runtime.
    pub fn install(
        recorder: Arc<Recorder>,
        capability: Capability,
        p2p: P2pBandwidth,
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
        let gossip = Self::new(recorder, &meter, capability, p2p)?;
        gossip.emit_context();
        *installed = Some(gossip.clone());
        // Re-announce the immutable context at most once a minute so a collector that starts
        // late can still interpret the series. Runs off the network task; never blocks a hook.
        let periodic = gossip.clone();
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(std::time::Duration::from_secs(1));
            interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                interval.tick().await;
                if periodic.recorder.stopped.load(Ordering::Acquire) {
                    break;
                }
                periodic.tick();
            }
        });
        Ok(gossip)
    }
    fn new(
        recorder: Arc<Recorder>,
        meter: &Meter,
        capability: Capability,
        p2p: P2pBandwidth,
    ) -> Result<Arc<Self>, String> {
        let Capability {
            hooks,
            partials,
            aggregate,
            envelope,
            da,
        } = capability;
        let mut context = recorder
            .bandwidth_context_data
            .clone()
            .ok_or("bandwidth profile disabled")?;
        let partials = partials && da;
        let present = [
            true, aggregate, true, envelope, da, true, partials, partials,
        ];
        let enabled = present.map(|on| on && hooks);
        let count = if partials { SERIES } else { 6 };
        let capability = |id: usize, on: bool, rx: bool| {
            let (status, hook, dispatch) = match (on, hooks, id, rx) {
                (false, _, _, _) => (
                    "not_applicable",
                    "No topic of this category exists on any configured fork of this network",
                    "none",
                ),
                (true, false, _, _) => (
                    "not_exposed",
                    "This build's rust-libp2p gossipsub has no payload observer (built without the gossipsub-payload-observer feature and patch); copies exist but are not counted and no series is exported",
                    "none",
                ),
                (true, true, PARTIAL_BODY | PARTIAL_METADATA, true) => (
                    "observed",
                    "gossipsub Behaviour::on_connection_handler_event: decoded partial message before peer, subscription and partial filtering; raw content lengths of nonempty bodies and present metadata. Excludes local reassembly",
                    "connection handler to Behaviour dispatch",
                ),
                (true, true, PARTIAL_BODY | PARTIAL_METADATA, false) => (
                    "observed",
                    "gossipsub Behaviour::send_message after accepting RpcOut::PartialMessage into the peer queue; raw content lengths of nonempty bodies and present metadata per recipient. Excludes failed inserts and local reassembly",
                    "none",
                ),
                (true, true, _, true) => (
                    "observed",
                    "gossipsub Behaviour::on_connection_handler_event HandlerEvent::Message entry: every decoded copy, valid and invalid lists, before duplicate, peer, subscription and validation filters; raw wire payload length",
                    "connection handler to Behaviour dispatch",
                ),
                (true, true, _, false) => (
                    "observed",
                    "gossipsub Behaviour::send_message after the per-peer outbound queue try_push succeeds: publish, forward and IWANT responses, one count per recipient; failed pushes are not counted; raw wire payload length",
                    "none",
                ),
            };
            json!({"status":status,"hook":hook,"dispatch_before_hook":dispatch})
        };
        context["descriptors"] = json!(
            present
                .iter()
                .take(count)
                .enumerate()
                .map(
                    |(id, on)| json!({"id":id,"category":category(id),"protocol":"gossipsub",
                    "representation":representation(id),"encoding":if id<6 {"snappy"}else{"opaque"},
                    "rx":capability(id,*on,true),"tx":capability(id,*on,false)})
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
        let mut instruments = vec![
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
        ];
        instruments.extend(p2p.install(meter, &mut context));
        Ok(Arc::new(Self {
            next_context_ns: AtomicU64::new(
                recorder.monotonic_ns().saturating_add(CONTEXT_INTERVAL_NS),
            ),
            recorder,
            counts,
            enabled,
            context,
            _instruments: instruments,
        }))
    }
    /// Whether any series is exported, i.e. the library hooks are installed.
    pub fn observed(&self) -> bool {
        self.enabled.iter().any(|on| *on)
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
    fn tick(&self) {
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
    use opentelemetry_sdk::metrics::{
        InMemoryMetricExporter, InMemoryMetricExporterBuilder, Temporality,
        data::{AggregatedMetrics, MetricData},
    };
    use std::collections::BTreeMap;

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
    async fn cumulative_counters_cover_only_observed_series() {
        let (endpoint, sink, stop) = crate::tests::collector().await;
        let mut cfg = crate::tests::config(&endpoint);
        cfg.cl_context_data = None;
        // The production body, as `client::start_families` builds it.
        cfg.bandwidth_context_data = Some(crate::client::bandwidth_context(
            "test-network",
            &format!("0x{:064x}", 1),
            1_800_000_000,
            std::time::Duration::from_secs(12),
            "test-commit",
            "unknown",
            "unknown",
            "test-libp2p",
        ));
        let recorder = Recorder::start(cfg).unwrap();
        let exporter = InMemoryMetricExporterBuilder::new().build();
        let provider = SdkMeterProvider::builder()
            .with_reader(PeriodicReader::builder(exporter.clone()).build())
            .build();
        let capability = Capability {
            hooks: true,
            partials: true,
            aggregate: true,
            envelope: false,
            da: true,
        };
        let gossip = Gossip::new(
            recorder.clone(),
            &provider.meter("test"),
            capability,
            P2pBandwidth::default(),
        )
        .unwrap();
        assert!(gossip.observed());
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
        for descriptor in &descriptors[6..] {
            assert!(
                descriptor["rx"]["hook"]
                    .as_str()
                    .unwrap()
                    .contains("decoded partial message")
            );
            assert!(
                descriptor["tx"]["hook"]
                    .as_str()
                    .unwrap()
                    .contains("RpcOut::PartialMessage")
            );
        }
        for descriptor in descriptors {
            for side in ["rx", "tx"] {
                let capability = &descriptor[side];
                assert_eq!(
                    capability["status"],
                    if descriptor["id"] == 3 {
                        "not_applicable"
                    } else {
                        "observed"
                    }
                );
                for field in ["hook", "dispatch_before_hook"] {
                    let text = capability[field].as_str().unwrap();
                    assert!(!text.is_empty() && text.len() <= 256, "{text}");
                }
            }
        }
        // Opt-in capture permits external validation against the traffic-context schema.
        if let Ok(path) = std::env::var("ETH_TELEMETRY_BANDWIDTH_CAPTURE") {
            std::fs::write(path, serde_json::to_vec_pretty(&[&context]).unwrap()).unwrap();
        }
        let _ = stop.send(());
    }

    /// Without the library hooks the profile states the gap and exports no series at all:
    /// an unavailable boundary must never read as zero traffic.
    #[tokio::test]
    async fn missing_library_hooks_are_not_exposed_and_export_no_series() {
        let (endpoint, sink, stop) = crate::tests::collector().await;
        let mut cfg = crate::tests::config(&endpoint);
        cfg.cl_context_data = None;
        cfg.bandwidth_context_data = Some(crate::client::bandwidth_context(
            "test-network",
            &format!("0x{:064x}", 1),
            1_800_000_000,
            std::time::Duration::from_secs(12),
            "test-commit",
            "unknown",
            "unknown",
            "test-libp2p",
        ));
        let recorder = Recorder::start(cfg).unwrap();
        let exporter = InMemoryMetricExporterBuilder::new().build();
        let provider = SdkMeterProvider::builder()
            .with_reader(PeriodicReader::builder(exporter.clone()).build())
            .build();
        let capability = Capability {
            hooks: false,
            partials: true,
            aggregate: true,
            envelope: false,
            da: true,
        };
        let gossip = Gossip::new(
            recorder.clone(),
            &provider.meter("test"),
            capability,
            P2pBandwidth::default(),
        )
        .unwrap();
        assert!(!gossip.observed());
        gossip.emit_context();
        gossip.observe(Direction::Rx, 2, 1000);
        gossip.observe_parts(Direction::Tx, Some(10), Some(1));
        assert!(collect(&provider, &exporter).is_empty());
        assert!(recorder.shutdown(std::time::Duration::from_secs(2)).await);
        let context = crate::tests::collector_records(&sink)
            .into_iter()
            .find(|r| r["event_name"] == "eth.cl.traffic_context")
            .unwrap();
        for descriptor in context["data"]["descriptors"].as_array().unwrap() {
            let expected = if descriptor["id"] == 3 {
                "not_applicable"
            } else {
                "not_exposed"
            };
            assert_eq!(descriptor["rx"]["status"], expected);
            assert_eq!(descriptor["tx"]["status"], expected);
            assert!(descriptor["rx"]["hook"].as_str().unwrap().len() <= 256);
        }
        let _ = stop.send(());
    }
}
