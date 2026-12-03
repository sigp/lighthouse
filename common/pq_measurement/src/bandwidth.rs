//! Gossip payload-copy accounting exported as cumulative `eth.cl.gossip.*` OpenTelemetry counters.
//! Hooks add to fixed atomics; the SDK reads them at each `OTEL_METRIC_EXPORT_INTERVAL`.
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
    Ok(SdkMeterProvider::builder()
        .with_resource(resource)
        .with_reader(PeriodicReader::builder(exporter).build())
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
    _instruments: [ObservableCounter<u64>; 2],
}
impl Gossip {
    /// One process-wide instance: the SDK keeps a single value per series, so every network
    /// service in the process shares these counters and the first configuration.
    pub fn install(
        recorder: Arc<Recorder>,
        partials: bool,
        envelope: bool,
        da: bool,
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
        let gossip = Self::new(recorder, &meter, partials, envelope, da)?;
        gossip.emit_context();
        *installed = Some(gossip.clone());
        Ok(gossip)
    }
    fn new(
        recorder: Arc<Recorder>,
        meter: &Meter,
        partials: bool,
        envelope: bool,
        da: bool,
    ) -> Result<Arc<Self>, String> {
        let mut context = recorder
            .bandwidth_context_data
            .clone()
            .ok_or("bandwidth profile disabled")?;
        let enabled = [true, true, true, envelope, da, true, partials, partials];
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
        ];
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
        let gossip =
            Gossip::new(recorder.clone(), &provider.meter("test"), true, false, true).unwrap();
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
        // Opt-in capture permits external validation against the traffic-context schema.
        if let Ok(path) = std::env::var("PQ_MEASUREMENT_BANDWIDTH_CAPTURE") {
            std::fs::write(path, serde_json::to_vec_pretty(&[&context]).unwrap()).unwrap();
        }
        let _ = stop.send(());
    }
}
