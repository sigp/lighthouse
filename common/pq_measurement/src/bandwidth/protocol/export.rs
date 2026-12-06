//! Export each partition from one source sample in the ordinary SDK export batch.

mod otlp;

use super::{Category, Partition, Protocol, Remainder};
use crate::bandwidth::Direction;
use opentelemetry_proto::tonic::{
    collector::metrics::v1::ExportMetricsServiceRequest,
    common::v1::{AnyValue, KeyValue, any_value},
    metrics::v1::{
        AggregationTemporality, Metric, NumberDataPoint, Sum, metric, number_data_point,
    },
};
use opentelemetry_sdk::error::OTelSdkResult;
use opentelemetry_sdk::metrics::{
    Temporality, data::ResourceMetrics, exporter::PushMetricExporter,
};
pub(crate) use otlp::Sender;
use std::{
    future::Future,
    sync::{Arc, OnceLock},
    time::Duration,
};

pub(super) const TOTAL: &str = "eth.cl.p2p.protocol.io";
const TOPIC: &str = "eth.cl.p2p.protocol.topic.io";
const REMAINDER: &str = "eth.cl.p2p.protocol.remainder.io";
const SCOPE: &str = "lighthouse.eth.telemetry";

type Partitions = [Option<(&'static str, Arc<Partition>)>; 2];

#[derive(Default)]
pub(crate) struct ProtocolMetrics(OnceLock<Partitions>);

impl ProtocolMetrics {
    pub(crate) fn install(&self, protocols: &[Protocol]) {
        let partitions = [super::Family::Gossipsub, super::Family::Waggle].map(|family| {
            let partition = protocols
                .iter()
                .find(|protocol| protocol.family == family)?
                .partition
                .as_ref()?
                .clone();
            Some((family.name(), partition))
        });
        let _ = self.0.set(partitions);
    }

    fn append(&self, request: &mut ExportMetricsServiceRequest) {
        let Some(partitions) = self.0.get() else {
            return;
        };
        let Some(scope) = request
            .resource_metrics
            .iter_mut()
            .flat_map(|resource| resource.scope_metrics.iter_mut())
            .find(|scope| {
                scope
                    .scope
                    .as_ref()
                    .is_some_and(|scope| scope.name == SCOPE)
            })
        else {
            return;
        };
        let mut totals = Vec::new();
        let mut topics = Vec::new();
        let mut remainders = Vec::new();
        for (family, partition) in partitions.iter().flatten() {
            for (direction, name) in [(Direction::Rx, "receive"), (Direction::Tx, "transmit")] {
                let Some(point) = partition.sample(direction) else {
                    continue;
                };
                let attrs = [
                    label("eth.cl.p2p.protocol.family", family),
                    label("network.io.direction", name),
                ];
                let new_point = |value: u64, extra: Option<KeyValue>| NumberDataPoint {
                    attributes: attrs.iter().cloned().chain(extra).collect(),
                    start_time_unix_nano: partition.epoch,
                    time_unix_nano: point.end,
                    value: Some(number_data_point::Value::AsInt(value as i64)),
                    ..Default::default()
                };
                totals.push(new_point(point.total, None));
                for (category, value) in Category::ALL.into_iter().zip(point.categories) {
                    if partition.observes(category) {
                        topics.push(new_point(
                            value,
                            Some(label("eth.cl.p2p.protocol.category", category.name())),
                        ));
                    }
                }
                for (reason, value) in Remainder::ALL.into_iter().zip(point.remainders) {
                    remainders.push(new_point(
                        value,
                        Some(label("eth.cl.p2p.protocol.remainder", reason.name())),
                    ));
                }
            }
        }
        for (name, description, data_points) in [
            (
                TOTAL,
                "Positive plaintext I/O on selected dissemination protocol streams",
                totals,
            ),
            (
                TOPIC,
                "Settled selected protocol bytes with one established topic owner",
                topics,
            ),
            (
                REMAINDER,
                "Settled selected protocol bytes by disjoint remainder reason",
                remainders,
            ),
        ] {
            if data_points.is_empty() {
                continue;
            }
            if let Some(metric::Data::Sum(sum)) = scope
                .metrics
                .iter_mut()
                .find(|metric| metric.name == name)
                .and_then(|metric| metric.data.as_mut())
            {
                sum.data_points.extend(data_points);
            } else {
                scope.metrics.push(Metric {
                    name: name.into(),
                    description: description.into(),
                    unit: "By".into(),
                    data: Some(metric::Data::Sum(Sum {
                        data_points,
                        aggregation_temporality: AggregationTemporality::Cumulative as i32,
                        is_monotonic: true,
                    })),
                    ..Default::default()
                });
            }
        }
    }
}

fn label(key: &str, value: &str) -> KeyValue {
    KeyValue {
        key: key.into(),
        value: Some(AnyValue {
            value: Some(any_value::Value::StringValue(value.into())),
        }),
    }
}

pub(crate) trait SendMetrics: Send + Sync + 'static {
    fn send(
        &self,
        request: ExportMetricsServiceRequest,
    ) -> impl Future<Output = OTelSdkResult> + Send;
}

pub(crate) struct Exporter<T> {
    partitions: Arc<ProtocolMetrics>,
    sender: T,
}

impl<T> Exporter<T> {
    pub(crate) fn new(partitions: Arc<ProtocolMetrics>, sender: T) -> Self {
        Self { partitions, sender }
    }
}

impl<T: SendMetrics> PushMetricExporter for Exporter<T> {
    async fn export(&self, metrics: &ResourceMetrics) -> OTelSdkResult {
        let mut request = ExportMetricsServiceRequest::from(metrics);
        self.partitions.append(&mut request);
        self.sender.send(request).await
    }

    fn force_flush(&self) -> OTelSdkResult {
        Ok(())
    }

    fn shutdown_with_timeout(&self, _: Duration) -> OTelSdkResult {
        Ok(())
    }

    fn temporality(&self) -> Temporality {
        Temporality::Cumulative
    }
}

#[cfg(test)]
pub(crate) mod test_support {
    use super::*;
    use prost::Message;
    use std::{collections::BTreeMap, sync::Mutex};

    #[derive(Clone, Default)]
    pub(crate) struct WireCapture(Arc<Mutex<Option<Vec<u8>>>>);

    impl SendMetrics for WireCapture {
        async fn send(&self, request: ExportMetricsServiceRequest) -> OTelSdkResult {
            *self.0.lock().unwrap() = Some(request.encode_to_vec());
            Ok(())
        }
    }

    impl WireCapture {
        pub(crate) fn take(&self) -> ExportMetricsServiceRequest {
            ExportMetricsServiceRequest::decode(self.0.lock().unwrap().take().unwrap().as_slice())
                .unwrap()
        }
    }

    pub(crate) fn string_label<'a>(labels: &'a [KeyValue], name: &str) -> &'a str {
        labels
            .iter()
            .find(|label| label.key == name)
            .and_then(|label| label.value.as_ref())
            .and_then(|value| value.value.as_ref())
            .and_then(|value| match value {
                any_value::Value::StringValue(value) => Some(value.as_str()),
                _ => None,
            })
            .unwrap()
    }

    pub(crate) fn check_partition_times(request: &ExportMetricsServiceRequest) {
        let mut intervals = BTreeMap::new();
        for (name, point) in points(request) {
            let family = string_label(&point.attributes, "eth.cl.p2p.protocol.family");
            let direction = string_label(&point.attributes, "network.io.direction");
            let interval = (point.start_time_unix_nano, point.time_unix_nano);
            let first = intervals.entry((family, direction)).or_insert(interval);
            assert_eq!(*first, interval, "{name} {family} {direction}");
            assert!(interval.0 > 0 && interval.0 <= interval.1);
        }
    }

    fn points(
        request: &ExportMetricsServiceRequest,
    ) -> impl Iterator<Item = (&str, &NumberDataPoint)> {
        request
            .resource_metrics
            .iter()
            .flat_map(|resource| &resource.scope_metrics)
            .flat_map(|scope| &scope.metrics)
            .filter(|metric| [TOTAL, TOPIC, REMAINDER].contains(&metric.name.as_str()))
            .flat_map(|metric| {
                let Some(metric::Data::Sum(sum)) = metric.data.as_ref() else {
                    panic!("expected protocol sum");
                };
                sum.data_points
                    .iter()
                    .map(|point| (metric.name.as_str(), point))
            })
    }

    #[test]
    fn raw_otlp_remains_coherent_during_overlapping_writes_and_receive_settlement() {
        use super::super::{ByteClass, Family};
        use ByteClass::{Remainder as Rest, Topic};
        use opentelemetry::metrics::MeterProvider as _;
        use opentelemetry_sdk::metrics::{PeriodicReader, SdkMeterProvider};
        use std::sync::Barrier;

        let mesh = Arc::new(Partition::new([Category::Aggregate]));
        let waggle = Arc::new(Partition::new([Category::Aggregate]));
        let partitions = Arc::new(ProtocolMetrics::default());
        assert!(
            partitions
                .0
                .set([
                    Some((Family::Gossipsub.name(), mesh.clone())),
                    Some((Family::Waggle.name(), waggle.clone())),
                ])
                .is_ok()
        );
        let sink = WireCapture::default();
        let provider = SdkMeterProvider::builder()
            .with_reader(PeriodicReader::builder(Exporter::new(partitions, sink.clone())).build())
            .build();
        let meter = provider.meter(SCOPE);
        let _counter = meter
            .u64_observable_counter("eth.cl.gossip.io")
            .with_callback(|counter| counter.observe(0, &[]))
            .build();
        let collect = || {
            provider.force_flush().unwrap();
            let raw = sink.take();
            check_partition_times(&raw);
            raw
        };
        let totals = |result: &ExportMetricsServiceRequest, family: &str, direction: &str| {
            let mut values = [0i64; 3];
            let mut count = 0;
            let mut interval = None;
            for (name, point) in points(result).filter(|(_, point)| {
                string_label(&point.attributes, "eth.cl.p2p.protocol.family") == family
                    && string_label(&point.attributes, "network.io.direction") == direction
            }) {
                let Some(number_data_point::Value::AsInt(value)) = point.value else {
                    panic!("expected positive or zero int64 points");
                };
                let index = match name {
                    TOTAL => 0,
                    TOPIC => 1,
                    _ => 2,
                };
                values[index] += value;
                count += 1;
                interval = Some((point.start_time_unix_nano, point.time_unix_nano));
            }
            if count == 0 {
                return None;
            }
            assert_eq!(count, 9);
            Some((values, interval.unwrap()))
        };

        let idle = collect();
        mesh.record(Direction::Rx, 35, []);
        mesh.record(Direction::Rx, 0, [(Topic(Category::Aggregate), 7)]);
        let before = collect();
        assert_eq!(
            totals(&before, "gossipsub", "receive").unwrap().0,
            [35, 7, 0]
        );

        let midpoint = Barrier::new(4);
        let resume = Barrier::new(4);
        let during = std::thread::scope(|scope| {
            for (direction, accepted, owned, rest) in [
                (Direction::Tx, 13, 10, 3),
                (Direction::Tx, 8, 5, 3),
                (Direction::Rx, 0, 9, 8),
            ] {
                let mesh = &mesh;
                let midpoint = &midpoint;
                let resume = &resume;
                scope.spawn(move || {
                    // The first run and any accepted-write increment are already visible
                    // in atomics while the emitter is deliberately suspended.
                    mesh.record(
                        direction,
                        accepted,
                        [
                            (Topic(Category::Aggregate), owned),
                            (Rest(Remainder::SharedFraming), rest),
                        ]
                        .into_iter()
                        .enumerate()
                        .map(|(i, run)| {
                            if i == 1 {
                                midpoint.wait();
                                resume.wait();
                            }
                            run
                        }),
                    );
                });
            }
            midpoint.wait();
            waggle.record(Direction::Tx, 4, [(Topic(Category::Aggregate), 4)]);
            let during = collect();
            // Release all writers before asserting to avoid parking other test threads on failure.
            resume.wait();
            assert_eq!(totals(&during, "gossipsub", "transmit"), None);
            assert_eq!(totals(&during, "gossipsub", "receive"), None);
            assert_eq!(totals(&during, "waggle", "transmit").unwrap().0, [4, 4, 0]);
            during
        });
        let after = collect();
        assert_eq!(
            totals(&after, "gossipsub", "transmit").unwrap().0,
            [21, 15, 6]
        );
        let (values, interval) = totals(&after, "gossipsub", "receive").unwrap();
        assert_eq!(values, [35, 16, 8]);
        assert_eq!(values[0] - values[1] - values[2], 11, "actual pending RX");
        let previous = totals(&before, "gossipsub", "receive").unwrap().1;
        assert_eq!(previous.0, interval.0);
        assert!(totals(&idle, "gossipsub", "receive").unwrap().1.1 < previous.1);
        assert!(previous.1 < interval.1);
        if let Some(path) = std::env::var_os("PQ_MEASUREMENT_P2P_CAPTURE_DIR") {
            for (name, request) in [
                ("idle", idle),
                ("before", before),
                ("during", during),
                ("after", after),
            ] {
                let path = std::path::Path::new(&path).join(format!("overlap-{name}-metrics.pb"));
                std::fs::write(path, request.encode_to_vec()).unwrap();
            }
        }
        provider.shutdown().unwrap();
    }
}
