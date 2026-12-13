use super::*;
use opentelemetry_proto::tonic::{
    collector::logs::v1::{
        ExportLogsPartialSuccess, ExportLogsServiceRequest, ExportLogsServiceResponse,
        logs_service_server::{LogsService, LogsServiceServer},
    },
    common::v1::{AnyValue, KeyValue, any_value},
};
use serde_json::json;
use std::{collections::BTreeMap, sync::Mutex};
use tokio_stream::wrappers::TcpListenerStream;
use tonic::{Request, Response, Status};

fn examples() -> Vec<Record> {
    let mut records: Vec<Record> =
        serde_json::from_str(include_str!("../tests/fixtures/examples.json")).unwrap();
    // Structural shared-batch fixtures exercise wire mapping only. Lighthouse's production
    // native validation currently has no shared batch hook.
    let shapes: Value =
        serde_json::from_str(include_str!("../tests/fixtures/conformance-shapes.json")).unwrap();
    records.extend(
        shapes["valid"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|case| case["record"]["event_name"] == "pq.validation_batch")
            .map(|case| serde_json::from_value(case["record"].clone()).unwrap()),
    );
    let metadata: Value =
        serde_json::from_str(include_str!("../tests/fixtures/conformance-metadata.json")).unwrap();
    records.extend(
        metadata["valid"]
            .as_array()
            .unwrap()
            .iter()
            .map(|case| serde_json::from_value(case["record"].clone()).unwrap()),
    );
    records
}
pub(crate) fn config(endpoint: &str) -> Config {
    let mut c = Config::new(
        endpoint,
        "test-node",
        "test-context",
        examples()[0].data.clone(),
    )
    .unwrap();
    c.export_timeout = Duration::from_millis(100);
    c.flush_interval = Duration::from_millis(20);
    c
}
fn family(r: &Recorder, name: &str) -> FamilyCounters {
    r.snapshot()
        .families
        .into_iter()
        .find(|(n, _)| *n == name)
        .unwrap()
        .1
}

fn json_value(value: &AnyValue) -> Value {
    match value.value.as_ref().unwrap() {
        any_value::Value::StringValue(s) => json!(s),
        any_value::Value::BoolValue(b) => json!(b),
        any_value::Value::IntValue(n) => json!(n),
        any_value::Value::DoubleValue(n) => json!(n),
        any_value::Value::ArrayValue(a) => Value::Array(a.values.iter().map(json_value).collect()),
        any_value::Value::KvlistValue(k) => Value::Object(
            k.values
                .iter()
                .map(|p| (p.key.clone(), json_value(p.value.as_ref().unwrap())))
                .collect(),
        ),
        any_value::Value::BytesValue(_) => panic!("no bytes in canonical measurement JSON"),
    }
}
fn attribute(attrs: &[KeyValue], name: &str) -> Value {
    json_value(
        attrs
            .iter()
            .find(|a| a.key == name)
            .unwrap()
            .value
            .as_ref()
            .unwrap(),
    )
}
pub(crate) fn reconstruct(request: &ExportLogsServiceRequest) -> Vec<Value> {
    request.resource_logs.iter().flat_map(|resource| {
        let attrs = &resource.resource.as_ref().unwrap().attributes;
        resource.scope_logs.iter().flat_map(move |scope| scope.log_records.iter().map(move |record| {
            assert!(record.trace_id.is_empty());assert!(record.span_id.is_empty());
            assert!(record.body.is_none());assert_eq!(record.severity_number,9);assert!(record.severity_text.is_empty());
            let data:serde_json::Map<String,Value>=record.attributes.iter().filter_map(|attribute|attribute.key.strip_prefix(if record.event_name.starts_with("eth.cl.traffic"){ "eth.cl.traffic." }else if record.event_name.starts_with("eth.cl."){ "eth.cl." }else{ "pq." }).map(|name|(name.to_owned(),json_value(attribute.value.as_ref().unwrap())))).collect();
            let normalized=json!({"schema_version":attribute(&record.attributes,"eth.telemetry.schema_version"),
                "event_name":record.event_name,"node_id":attribute(attrs,"eth.node.id"),"service_name":attribute(attrs,"service.name"),"process_id":attribute(attrs,"service.instance.id"),
                "event_seq":attribute(&record.attributes,"eth.telemetry.event_seq"),"context_id":attribute(&record.attributes,"eth.telemetry.context_id"),
                "mode":attribute(&record.attributes,"eth.telemetry.mode"),"timestamp_unix_ns":record.time_unix_nano.to_string(),"data":data});
            let parsed:Record=serde_json::from_value(normalized.clone()).unwrap();
            let actual=record.attributes.iter().find(|value|value.key=="error.type").map(|value|json_value(value.value.as_ref().unwrap()));
            assert_eq!(actual,transport::error_type(&parsed).map(|value|json!(value)));
            normalized
        }))
    }).collect()
}

#[test]
fn canonical_examples_round_trip_exactly() {
    for record in examples() {
        assert!(valid_body(&record.data, 65536));
        assert_eq!(
            reconstruct(&transport::request(&[&record])),
            vec![serde_json::to_value(&record).unwrap()]
        );
    }
}

#[test]
fn endpoint_configuration_is_explicit() {
    for good in [
        "http://localhost:4317",
        "https://collector.example:443/",
        "http://[::1]:4317",
        "http://localhost:80",
        "http://localhost",
    ] {
        assert!(validate_endpoint(good).is_ok(), "{good}");
    }
    for bad in [
        "",
        "localhost:4317",
        "ftp://localhost:4317",
        "https://u:p@localhost:4317",
        "http://localhost:4317/logs",
        "http://localhost:4317?x=y",
        "http://localhost:4317#fragment",
        "http://localhost:0",
        " http://localhost:4317",
        "http://:4317",
    ] {
        assert!(validate_endpoint(bad).is_err(), "{bad}");
    }
}

#[tokio::test]
#[ignore = "manual hook-path microbenchmark; excludes backend/export work"]
async fn measure_hook_path_overhead() {
    use std::hint::black_box;
    assert!(global().is_none());
    let iterations = 1_000_000_u32;
    let start = Instant::now();
    for _ in 0..iterations {
        black_box(global());
    }
    let disabled_ns = start.elapsed().as_nanos() as f64 / f64::from(iterations);
    let mut cfg = config("http://127.0.0.1:1");
    cfg.queue_capacity = 16_384;
    let recorder = Recorder::start(cfg).unwrap();
    let start = Instant::now();
    for _ in 0..16_384 {
        let received = recorder.point();
        black_box(recorder.emit("pq.aggregate_received",&received,Mode::Production,json!({
            "message":{"topic":"/eth2/01234567/beacon_aggregate_and_proof/ssz_snappy","transport":"gossipsub","gossip_message_id":"0x0123456789012345678901234567890123456789"},
            "attempt":recorder.reference(),"received":received
        })));
    }
    let admitted_ns = start.elapsed().as_nanos() as f64 / 16_384_f64;
    assert_eq!(family(&recorder, "pq.aggregate_received").dropped, 0);
    let start = Instant::now();
    for _ in 0..16_384 {
        let received = recorder.point();
        black_box(recorder.emit("pq.aggregate_received",&received,Mode::Production,json!({
            "message":{"topic":"/eth2/01234567/beacon_aggregate_and_proof/ssz_snappy","transport":"gossipsub","gossip_message_id":"0x0123456789012345678901234567890123456789"},
            "attempt":recorder.reference(),"received":received
        })));
    }
    let dropped_ns = start.elapsed().as_nanos() as f64 / 16_384_f64;
    assert_eq!(family(&recorder, "pq.aggregate_received").dropped, 16_384);
    eprintln!(
        "PQ hook-path microbenchmark: disabled global lookup {disabled_ns:.1} ns; enabled point+JSON+ID+successful queue {admitted_ns:.1} ns; same path with full-queue drop {dropped_ns:.1} ns. Current-thread worker did not run: excludes serialization, network, native proof work, and full-node contention."
    );
}

#[test]
fn clocks_never_subtract_across_processes_or_backwards() {
    let a = Point {
        process_id: "a".into(),
        mono_ns: "100".into(),
        unix_ns: "300".into(),
    };
    let mut b = Point {
        process_id: "a".into(),
        mono_ns: "200".into(),
        unix_ns: "50".into(),
    };
    assert_eq!(b.elapsed_ns_since(&a), Some(100)); // Wall time jumped backwards.
    assert_eq!(a.elapsed_ns_since(&b), None);
    b.process_id = "restarted".into();
    assert_eq!(b.elapsed_ns_since(&a), None);
}

#[tokio::test]
async fn bounded_queue_is_nonblocking_and_accounts_every_logical_record() {
    let mut c = config("http://127.0.0.1:1");
    c.queue_capacity = 2;
    let recorder = Recorder::start(c).unwrap();
    let start = Instant::now();
    for _ in 0..10_000 {
        recorder.emit(
            "pq.aggregate_received",
            &recorder.point(),
            Mode::Production,
            json!({"test":"bounded"}),
        );
    }
    // The current-thread runtime has not yielded, so exactly two records can be queued.
    assert_eq!(recorder.snapshot().queue_depth, 2);
    assert_eq!(family(&recorder, "pq.aggregate_received").generated, 10_000);
    assert_eq!(family(&recorder, "pq.aggregate_received").dropped, 9_998);
    assert!(start.elapsed() < Duration::from_secs(2));
    assert!(recorder.shutdown(Duration::from_secs(2)).await);
    assert_eq!(family(&recorder, "pq.aggregate_received").dropped, 10_000);
    assert!(recorder.snapshot().export_errors > 0);
}

#[tokio::test]
async fn identities_restart_and_invalid_records_leave_sequence_gaps() {
    let a = Recorder::start(config("http://127.0.0.1:1")).unwrap();
    let b = Recorder::start(config("http://127.0.0.1:1")).unwrap();
    assert_ne!(a.process_id(), b.process_id());
    assert_ne!(a.reference(), a.reference());
    let before = a.next_seq.load(Ordering::Relaxed);
    assert!(!a.emit(
        "pq.aggregate_received",
        &a.point(),
        Mode::Production,
        json!({"null":null})
    ));
    assert_eq!(a.next_seq.load(Ordering::Relaxed), before + 1);
    assert!(!a.emit(
        "pq.aggregate_received",
        &a.point(),
        Mode::Production,
        json!({"overflow":u64::MAX})
    ));
    assert!(!a.emit(
        "pq.aggregate_received",
        &a.point(),
        Mode::Production,
        json!({"float":1.5})
    ));
    assert!(!a.emit(
        "pq.aggregate_received",
        &b.point(),
        Mode::Production,
        json!({})
    ));
    assert_eq!(family(&a, "pq.aggregate_received").dropped, 4);
    a.record_summary_eviction("pq.aggregate_received");
    assert_eq!(family(&a, "pq.aggregate_received").summary_evictions, 1);
    assert!(a.shutdown(Duration::from_secs(2)).await);
    assert!(b.shutdown(Duration::from_secs(2)).await);
}

#[derive(Default)]
pub(crate) struct Collector {
    requests: Mutex<Vec<ExportLogsServiceRequest>>,
    metadata: Mutex<Vec<tonic::metadata::MetadataMap>>,
    fail: AtomicBool,
    stall: AtomicBool,
    replies: Mutex<BTreeMap<&'static str, CollectorReply>>,
    context_replies: Mutex<BTreeMap<String, CollectorReply>>,
    http_headers: Mutex<Vec<String>>,
}

#[derive(Clone, Copy, Default)]
enum CollectorReply {
    #[default]
    Full,
    Partial(i64, &'static str),
    GzipPartial,
    Unavailable,
    InvalidArgument,
    Cancelled,
    MalformedProtobuf,
    Oversized,
    Stall,
    StallBody,
}

impl CollectorReply {
    fn response(self) -> ExportLogsServiceResponse {
        let partial_success = match self {
            Self::Full => None,
            Self::Partial(rejected_log_records, error_message) => Some(ExportLogsPartialSuccess {
                rejected_log_records,
                error_message: error_message.into(),
            }),
            Self::GzipPartial => Some(ExportLogsPartialSuccess {
                rejected_log_records: 1,
                error_message: "injected rejection in gzip response".into(),
            }),
            Self::Oversized => Some(ExportLogsPartialSuccess {
                rejected_log_records: 0,
                error_message: "a".repeat(4 * 1024 * 1024),
            }),
            Self::Unavailable
            | Self::InvalidArgument
            | Self::Cancelled
            | Self::Stall
            | Self::StallBody
            | Self::MalformedProtobuf => {
                unreachable!("handled by the transport")
            }
        };
        ExportLogsServiceResponse { partial_success }
    }
}

impl Collector {
    fn set_reply(&self, event: &'static str, reply: CollectorReply) {
        self.replies.lock().unwrap().insert(event, reply);
    }

    fn receive(&self, request: ExportLogsServiceRequest) -> CollectorReply {
        let first = request
            .resource_logs
            .iter()
            .flat_map(|r| &r.scope_logs)
            .flat_map(|s| &s.log_records)
            .next();
        let event = first.map_or("", |r| r.event_name.as_str());
        let context_reply = first
            .filter(|r| r.event_name == "eth.cl.context")
            .and_then(|r| {
                let id = attribute(&r.attributes, "eth.telemetry.context_id");
                self.context_replies
                    .lock()
                    .unwrap()
                    .get(id.as_str().unwrap())
                    .copied()
            });
        let reply = if self.stall.load(Ordering::Relaxed) {
            CollectorReply::Stall
        } else if self.fail.load(Ordering::Relaxed) {
            CollectorReply::Unavailable
        } else {
            context_reply.unwrap_or_else(|| {
                self.replies
                    .lock()
                    .unwrap()
                    .get(event)
                    .copied()
                    .unwrap_or_default()
            })
        };
        self.requests.lock().unwrap().push(request);
        reply
    }
}

struct CollectorService(Arc<Collector>);

#[tonic::async_trait]
impl LogsService for CollectorService {
    async fn export(
        &self,
        request: Request<ExportLogsServiceRequest>,
    ) -> Result<Response<ExportLogsServiceResponse>, Status> {
        self.0
            .metadata
            .lock()
            .unwrap()
            .push(request.metadata().clone());
        let reply = self.0.receive(request.into_inner());
        match reply {
            CollectorReply::Unavailable => Err(Status::unavailable("injected outage")),
            CollectorReply::InvalidArgument => {
                Err(Status::invalid_argument("injected bad request"))
            }
            CollectorReply::Cancelled => Err(Status::cancelled("injected cancellation")),
            CollectorReply::Stall => std::future::pending().await,
            _ => Ok(Response::new(reply.response())),
        }
    }
}

pub(crate) async fn collector() -> (String, Arc<Collector>, tokio::sync::oneshot::Sender<()>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = format!("http://{}", listener.local_addr().unwrap());
    let service = Arc::new(Collector::default());
    let (stop, stopped) = tokio::sync::oneshot::channel();
    let clone = service.clone();
    tokio::spawn(async move {
        tonic::transport::Server::builder()
            .add_service(
                LogsServiceServer::new(CollectorService(clone))
                    .accept_compressed(tonic::codec::CompressionEncoding::Gzip),
            )
            .serve_with_incoming_shutdown(TcpListenerStream::new(listener), async {
                let _ = stopped.await;
            })
            .await
            .unwrap();
    });
    (endpoint, service, stop)
}

#[tokio::test]
async fn grpc_gzip_authentication_and_ambient_trace_isolation() {
    use opentelemetry::trace::{
        SpanContext, SpanId, TraceContextExt, TraceFlags, TraceId, TraceState,
    };
    let (endpoint, collector, stop) = collector().await;
    let mut cfg = config(&endpoint);
    cfg.settings.gzip = true;
    cfg.settings
        .headers
        .insert("authorization".into(), "Bearer test-token,decoded".into());
    let recorder = Recorder::start(cfg).unwrap();
    let span = SpanContext::new(
        TraceId::from_bytes([1; 16]),
        SpanId::from_bytes([2; 8]),
        TraceFlags::SAMPLED,
        true,
        TraceState::default(),
    );
    {
        let _guard = opentelemetry::Context::new()
            .with_remote_span_context(span)
            .with_telemetry_suppressed()
            .attach();
        assert!(opentelemetry::Context::is_current_telemetry_suppressed());
        tracing::info!("ordinary log must not enter dedicated event exporter");
        let example = examples()
            .into_iter()
            .find(|record| record.event_name == "pq.aggregate_received")
            .unwrap();
        assert!(recorder.emit(
            "pq.aggregate_received",
            &recorder.point(),
            example.mode,
            example.data
        ));
    }
    assert!(recorder.shutdown(Duration::from_secs(2)).await);
    assert_eq!(recorder.snapshot().export_errors, 0);
    assert!(collector.metadata.lock().unwrap().iter().all(|headers| {
        headers.get("authorization").unwrap() == "Bearer test-token,decoded"
            && headers.get("grpc-encoding").unwrap() == "gzip"
    }));
    let records: Vec<_> = collector
        .requests
        .lock()
        .unwrap()
        .iter()
        .flat_map(reconstruct)
        .collect();
    assert!(
        records
            .iter()
            .any(|record| record["event_name"] == "pq.aggregate_received")
    );
    assert!(records.iter().all(|record| matches!(
        record["event_name"].as_str(),
        Some("pq.context" | "pq.aggregate_received")
    )));
    assert_eq!(
        family(&recorder, "pq.aggregate_received").export_unconfirmed,
        1
    );
    let _ = stop.send(());
}

#[tokio::test]
async fn stalled_sdk_export_obeys_bounded_shutdown_and_counts_loss() {
    let (endpoint, collector, stop) = collector().await;
    collector.stall.store(true, Ordering::Relaxed);
    let mut cfg = config(&endpoint);
    cfg.export_timeout = Duration::from_millis(80);
    let recorder = Recorder::start(cfg).unwrap();
    assert!(recorder.emit(
        "pq.aggregate_received",
        &recorder.point(),
        Mode::Production,
        json!({"test":true})
    ));
    let start = Instant::now();
    assert!(!recorder.shutdown(Duration::from_millis(1)).await);
    assert!(start.elapsed() < Duration::from_millis(200));
    assert!(recorder.shutdown(Duration::from_secs(2)).await);
    assert!(recorder.snapshot().export_errors > 0);
    assert_eq!(family(&recorder, "pq.aggregate_received").dropped, 1);
    assert_eq!(
        family(&recorder, "pq.aggregate_received").export_unconfirmed,
        0
    );
    let _ = stop.send(());
}

async fn serve_http_request(mut socket: tokio::net::TcpStream, service: Arc<Collector>) {
    use prost::Message;
    use std::io::Write;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let mut bytes = Vec::new();
    let header_end = loop {
        let mut buffer = [0; 4096];
        let count = socket.read(&mut buffer).await.unwrap();
        // A connection cancelled before it writes headers carries no export request.
        if count == 0 {
            return;
        }
        bytes.extend_from_slice(&buffer[..count]);
        assert!(bytes.len() <= 2 * 1024 * 1024);
        if let Some(index) = bytes.windows(4).position(|part| part == b"\r\n\r\n") {
            break index + 4;
        }
    };
    let headers = String::from_utf8(bytes[..header_end].to_vec()).unwrap();
    let content_length: usize = headers
        .lines()
        .find_map(|line| {
            line.to_ascii_lowercase()
                .strip_prefix("content-length: ")
                .map(str::to_owned)
        })
        .unwrap()
        .parse()
        .unwrap();
    assert!(content_length <= 2 * 1024 * 1024);
    while bytes.len() < header_end + content_length {
        let mut buffer = [0; 4096];
        let count = socket.read(&mut buffer).await.unwrap();
        assert!(count > 0);
        bytes.extend_from_slice(&buffer[..count]);
    }
    service.http_headers.lock().unwrap().push(headers);
    let request =
        ExportLogsServiceRequest::decode(&bytes[header_end..header_end + content_length]).unwrap();
    let reply = service.receive(request);
    let (status, body) = match reply {
        CollectorReply::Stall => return std::future::pending().await,
        CollectorReply::Cancelled => return,
        CollectorReply::Unavailable => ("503 Service Unavailable", vec![]),
        CollectorReply::InvalidArgument => ("400 Bad Request", vec![]),
        CollectorReply::MalformedProtobuf => ("200 OK", vec![0x0a, 0xff]),
        CollectorReply::StallBody => {
            socket.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/x-protobuf\r\nContent-Length: 2\r\n\r\n").await.unwrap();
            return std::future::pending().await;
        }
        _ => ("200 OK", reply.response().encode_to_vec()),
    };
    let (encoding_header, body) = if matches!(
        reply,
        CollectorReply::GzipPartial | CollectorReply::Oversized
    ) {
        let mut gzip = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        gzip.write_all(&body).unwrap();
        ("Content-Encoding: gzip\r\n", gzip.finish().unwrap())
    } else {
        ("", body)
    };
    let response = format!(
        "HTTP/1.1 {status}\r\nContent-Type: application/x-protobuf\r\n{encoding_header}Content-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    socket.write_all(response.as_bytes()).await.unwrap();
    if let Err(error) = socket.write_all(&body).await {
        // The bounded client can close an oversized response before the socket write completes.
        assert!(matches!(reply, CollectorReply::Oversized), "{error}");
    }
}

async fn http_collector() -> (String, Arc<Collector>, tokio::sync::oneshot::Sender<()>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = format!("http://{}/custom/logs", listener.local_addr().unwrap());
    let service = Arc::new(Collector::default());
    let clone = service.clone();
    let (stop, mut stopped) = tokio::sync::oneshot::channel::<()>();
    tokio::spawn(async move {
        let mut requests = tokio::task::JoinSet::new();
        loop {
            tokio::select! {
                _ = &mut stopped => break,
                accept = listener.accept() => {
                    let (socket, _) = accept.unwrap();
                    requests.spawn(serve_http_request(socket, clone.clone()));
                }
                Some(result) = requests.join_next() => result.unwrap(),
            }
        }
    });
    (endpoint, service, stop)
}

async fn otlp_collector(
    protocol: Protocol,
) -> (Config, Arc<Collector>, tokio::sync::oneshot::Sender<()>) {
    let (endpoint, service, stop) = match protocol {
        Protocol::Grpc => collector().await,
        Protocol::HttpProtobuf => http_collector().await,
    };
    let mut config = config("http://127.0.0.1:1");
    config.endpoint = endpoint.clone();
    config.settings.endpoint = endpoint;
    config.settings.protocol = protocol;
    config.export_timeout = Duration::from_millis(250);
    (config, service, stop)
}

#[tokio::test]
async fn http_protobuf_exports_real_sdk_payload_and_validated_authentication() {
    let (endpoint, received, stop) = http_collector().await;
    let values = std::collections::BTreeMap::from([
        ("OTEL_EXPORTER_OTLP_LOGS_ENDPOINT", endpoint.as_str()),
        ("OTEL_EXPORTER_OTLP_LOGS_PROTOCOL", "http/protobuf"),
        (
            "OTEL_EXPORTER_OTLP_LOGS_HEADERS",
            "authorization=Bearer%20test%2Ctoken,x-pq-test=a+b%3Dc",
        ),
        (
            "OTEL_RESOURCE_ATTRIBUTES",
            "eth.node.id=node-http,service.instance.id=forbidden-static-id,cloud.region=testing",
        ),
    ]);
    let settings = ExportSettings::parse("lighthouse-bn", |key| {
        values.get(key).map(|value| value.to_string())
    })
    .unwrap();
    assert!(settings.ignored_instance_id);
    let mut cfg =
        Config::from_settings(settings, "http-context", examples()[0].data.clone()).unwrap();
    cfg.export_timeout = Duration::from_secs(1);
    let recorder = Recorder::start(cfg).unwrap();
    let example = examples()
        .into_iter()
        .find(|record| record.event_name == "pq.aggregate_received")
        .unwrap();
    assert!(recorder.emit(
        "pq.aggregate_received",
        &recorder.point(),
        example.mode,
        example.data
    ));
    assert!(recorder.shutdown(Duration::from_secs(3)).await);
    assert_eq!(recorder.snapshot().export_errors, 0);
    assert_eq!(
        family(&recorder, "pq.aggregate_received").export_unconfirmed,
        1
    );
    {
        let requests = received.requests.lock().unwrap();
        let headers = received.http_headers.lock().unwrap();
        assert!(!requests.is_empty());
        assert_eq!(headers.len(), requests.len());
        for headers in headers.iter() {
            assert!(headers.starts_with("POST /custom/logs HTTP/1.1\r\n"));
            assert!(headers.contains("authorization: Bearer test,token\r\n"));
            assert!(headers.contains("x-pq-test: a+b=c\r\n"));
            assert!(headers.contains("content-type: application/x-protobuf\r\n"));
        }
        for request in requests.iter() {
            for record in reconstruct(request) {
                assert_eq!(record["process_id"], recorder.process_id());
                assert_eq!(record["service_name"], "lighthouse-bn");
                assert_eq!(record["node_id"], "node-http");
            }
            for resource in &request.resource_logs {
                assert_eq!(
                    attribute(
                        &resource.resource.as_ref().unwrap().attributes,
                        "cloud.region"
                    ),
                    "testing"
                );
            }
        }
    }
    let _ = stop.send(());
}

async fn wait_until(condition: impl Fn() -> bool) {
    tokio::time::timeout(Duration::from_secs(3), async {
        while !condition() {
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
    })
    .await
    .expect("collector condition timed out");
}

pub(crate) fn collector_protobuf(collector: &Collector) -> Vec<Vec<u8>> {
    collector
        .requests
        .lock()
        .unwrap()
        .iter()
        .map(prost::Message::encode_to_vec)
        .collect()
}

pub(crate) fn collector_records(collector: &Collector) -> Vec<Value> {
    collector
        .requests
        .lock()
        .unwrap()
        .iter()
        .flat_map(reconstruct)
        .collect()
}

#[tokio::test]
async fn context_is_not_replayed_on_idle_ticks_ordinary_batches_or_shutdown() {
    let (endpoint, collector, stop) = collector().await;
    let mut cfg = config(&endpoint);
    cfg.batch_size = 2;
    let recorder = Recorder::start(cfg).unwrap();
    wait_until(|| !collector.requests.lock().unwrap().is_empty()).await;
    // Several ordinary timer ticks with no data must produce no export requests.
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(collector.requests.lock().unwrap().len(), 1);
    for _ in 0..10 {
        assert!(recorder.emit(
            "pq.aggregate_received",
            &recorder.point(),
            Mode::Production,
            json!({"receipt":true})
        ));
    }
    wait_until(|| family(&recorder, "pq.aggregate_received").export_unconfirmed == 10).await;
    let requests = collector.requests.lock().unwrap().len();
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(collector.requests.lock().unwrap().len(), requests);
    assert!(recorder.shutdown(Duration::from_secs(2)).await);
    assert_eq!(collector.requests.lock().unwrap().len(), requests);
    let records = collector_records(&collector);
    assert_eq!(records.first().unwrap()["event_name"], "pq.context");
    assert_eq!(
        records
            .iter()
            .filter(|r| r["event_name"] == "pq.context")
            .count(),
        1
    );
    assert_eq!(records.len(), 11);
    let context = family(&recorder, "pq.context");
    assert_eq!(context.generated, 1);
    assert_eq!(context.export_unconfirmed, 1);
    assert_eq!(context.dropped, 0);
    let _ = stop.send(());
}

#[tokio::test]
async fn failed_data_export_replays_context_before_next_batch_and_preserves_accounting() {
    let (endpoint, collector, stop) = collector().await;
    let recorder = Recorder::start(config(&endpoint)).unwrap();
    let emit = || {
        assert!(recorder.emit(
            "pq.aggregate_received",
            &recorder.point(),
            Mode::Production,
            json!({"receipt":true})
        ))
    };
    emit();
    wait_until(|| family(&recorder, "pq.aggregate_received").export_unconfirmed == 1).await;
    collector.set_reply("pq.aggregate_received", CollectorReply::Unavailable);
    emit();
    wait_until(|| family(&recorder, "pq.aggregate_received").dropped == 1).await;
    let requests = collector.requests.lock().unwrap().len();
    tokio::time::sleep(Duration::from_millis(100)).await;
    // Context already reached the collector once; an outage alone needs no idle replay.
    assert_eq!(collector.requests.lock().unwrap().len(), requests);
    collector.set_reply("pq.aggregate_received", CollectorReply::Full);
    emit();
    // Recovery must also work while draining the last queued records at shutdown.
    assert!(recorder.shutdown(Duration::from_secs(2)).await);
    let records = collector_records(&collector);
    assert_eq!(
        records
            .iter()
            .map(|r| r["event_name"].as_str().unwrap())
            .collect::<Vec<_>>(),
        [
            "pq.context",
            "pq.aggregate_received",
            "pq.aggregate_received",
            "pq.context",
            "pq.aggregate_received"
        ]
    );
    assert_eq!(records[0], records[3]); // Retry preserves the original immutable identity.
    let receipts = family(&recorder, "pq.aggregate_received");
    assert_eq!(receipts.generated, 3);
    assert_eq!(receipts.dropped, 1);
    assert_eq!(receipts.export_unconfirmed, 2);
    assert_eq!(family(&recorder, "pq.context").generated, 1);
    assert_eq!(family(&recorder, "pq.context").export_unconfirmed, 1);
    assert_eq!(recorder.snapshot().export_errors, 1);
    let _ = stop.send(());
}

#[tokio::test]
async fn immediate_idle_shutdown_still_submits_context_once() {
    let (endpoint, collector, stop) = collector().await;
    let recorder = Recorder::start(config(&endpoint)).unwrap();
    assert!(recorder.shutdown(Duration::from_secs(2)).await);
    let records = collector_records(&collector);
    assert_eq!(records.len(), 1);
    assert_eq!(records[0]["event_name"], "pq.context");
    assert_eq!(family(&recorder, "pq.context").export_unconfirmed, 1);
    let _ = stop.send(());
}

#[tokio::test]
async fn grpc_export_survives_outage_preserves_identity_and_structured_data() {
    let (endpoint, collector, stop) = collector().await;
    collector.fail.store(true, Ordering::Relaxed);
    let recorder = Recorder::start(config(&endpoint)).unwrap();
    wait_until(|| recorder.snapshot().export_errors > 0).await;
    collector.fail.store(false, Ordering::Relaxed);
    let received = recorder.point();
    let attempt = recorder.reference();
    let data = json!({"message":{"topic":"/eth2/test/beacon_aggregate_and_proof/ssz_snappy","transport":"gossipsub","gossip_message_id":"0x0123"},"attempt":attempt,"received":received});
    assert!(recorder.emit(
        "pq.aggregate_received",
        &received,
        Mode::Production,
        data.clone()
    ));
    assert!(recorder.shutdown(Duration::from_secs(2)).await);
    let records: Vec<_> = collector
        .requests
        .lock()
        .unwrap()
        .iter()
        .flat_map(reconstruct)
        .collect();
    let contexts: Vec<_> = records
        .iter()
        .filter(|r| r["event_name"] == "pq.context")
        .collect();
    assert!(contexts.len() >= 2);
    assert!(contexts.windows(2).all(|p| p[0] == p[1]));
    assert_eq!(family(&recorder, "pq.context").generated, 1);
    let receipt = records
        .iter()
        .find(|r| r["event_name"] == "pq.aggregate_received")
        .unwrap();
    assert_eq!(receipt["data"], data);
    assert_eq!(receipt["timestamp_unix_ns"], json!(received.unix_ns));
    assert_eq!(receipt["process_id"], json!(recorder.process_id()));
    assert_eq!(family(&recorder, "pq.aggregate_received").dropped, 0);
    // Opt-in capture permits external validation of actual exporter output against the common specification.
    if let Ok(path) = std::env::var("PQ_MEASUREMENT_TEST_CAPTURE") {
        let pq: Vec<_> = records
            .iter()
            .filter(|r| r["event_name"].as_str().unwrap().starts_with("pq."))
            .collect();
        let cl: Vec<_> = records
            .iter()
            .filter(|r| r["event_name"].as_str().unwrap().starts_with("eth.cl."))
            .collect();
        std::fs::write(
            format!("{path}.cl.json"),
            serde_json::to_vec_pretty(&cl).unwrap(),
        )
        .unwrap();
        std::fs::write(path, serde_json::to_vec_pretty(&pq).unwrap()).unwrap();
    }
    let _ = stop.send(());
}

fn emit_sample(recorder: &Recorder, event: &'static str) {
    assert!(recorder.emit(
        event,
        &recorder.point(),
        Mode::Production,
        json!({"example":true})
    ));
}

#[derive(Clone, Copy)]
struct ExpectedExport {
    rejected: u64,
    discarded: u64,
    failures: u64,
    warnings: u64,
    skip_following: bool,
}

const CLEAN_EXPORT: ExpectedExport = ExpectedExport {
    rejected: 0,
    discarded: 0,
    failures: 0,
    warnings: 0,
    skip_following: false,
};

async fn check_export_reply(protocol: Protocol, reply: CollectorReply, expected: ExpectedExport) {
    let (mut config, collector, _stop) = otlp_collector(protocol).await;
    config.flush_interval = Duration::from_secs(60);
    config.batch_size = 4;
    collector.set_reply("pq.aggregate_received", reply);
    let recorder = Recorder::start(config).unwrap();
    wait_until(|| family(&recorder, "pq.context").export_unconfirmed == 1).await;
    for _ in 0..3 {
        emit_sample(&recorder, "pq.aggregate_received");
    }
    emit_sample(&recorder, "pq.aggregate_processed");
    assert!(recorder.shutdown(Duration::from_secs(2)).await);
    let observed = family(&recorder, "pq.aggregate_received");
    assert_eq!(observed.generated, 3);
    assert_eq!(observed.export_rejected, expected.rejected);
    assert_eq!(observed.dropped, expected.discarded);
    assert_eq!(observed.export_unconfirmed, 3 - expected.discarded);
    assert_eq!(recorder.snapshot().export_errors, expected.failures);
    assert_eq!(recorder.snapshot().export_warnings, expected.warnings);

    let processed = family(&recorder, "pq.aggregate_processed");
    assert_eq!(processed.generated, 1);
    assert_eq!(processed.dropped, u64::from(expected.skip_following));
    assert_eq!(
        processed.export_unconfirmed,
        u64::from(!expected.skip_following)
    );

    let requests = collector.requests.lock().unwrap();
    assert_eq!(requests.len(), if expected.skip_following { 2 } else { 3 });
    let receipts = reconstruct(&requests[1]);
    assert_eq!(receipts.len(), 3);
    for (offset, record) in receipts.iter().enumerate() {
        assert_eq!(record["event_name"], "pq.aggregate_received");
        assert_eq!(record["event_seq"], offset + 1);
        assert_eq!(record["process_id"], recorder.process_id());
    }
    if !expected.skip_following {
        let processed = reconstruct(&requests[2]);
        assert_eq!(processed[0]["event_name"], "pq.aggregate_processed");
        assert_eq!(processed[0]["event_seq"], 4);
    }
}

#[tokio::test]
async fn grpc_and_http_acknowledgements_count_only_the_rejected_records_without_retry() {
    for protocol in [Protocol::Grpc, Protocol::HttpProtobuf] {
        for (reply, expected) in [
            (CollectorReply::Full, CLEAN_EXPORT),
            (CollectorReply::Partial(0, ""), CLEAN_EXPORT),
            (
                CollectorReply::Partial(0, "injected warning"),
                ExpectedExport {
                    warnings: 1,
                    ..CLEAN_EXPORT
                },
            ),
            (
                CollectorReply::Partial(1, "injected mixed admission"),
                ExpectedExport {
                    rejected: 1,
                    discarded: 1,
                    ..CLEAN_EXPORT
                },
            ),
            (
                CollectorReply::Partial(3, "injected all rejected"),
                ExpectedExport {
                    rejected: 3,
                    discarded: 3,
                    ..CLEAN_EXPORT
                },
            ),
        ] {
            check_export_reply(protocol, reply, expected).await;
        }
    }
    check_export_reply(
        Protocol::HttpProtobuf,
        CollectorReply::GzipPartial,
        ExpectedExport {
            rejected: 1,
            discarded: 1,
            ..CLEAN_EXPORT
        },
    )
    .await;
}

#[tokio::test]
async fn grpc_and_http_export_failures_keep_call_and_record_counts_distinct() {
    const FAILED_EXPORT: ExpectedExport = ExpectedExport {
        discarded: 3,
        failures: 1,
        ..CLEAN_EXPORT
    };
    for protocol in [Protocol::Grpc, Protocol::HttpProtobuf] {
        for reply in [
            CollectorReply::Partial(-1, "negative rejections"),
            CollectorReply::Partial(4, "more rejections than records"),
            CollectorReply::InvalidArgument,
            CollectorReply::Oversized,
        ] {
            check_export_reply(protocol, reply, FAILED_EXPORT).await;
        }
        for reply in [
            CollectorReply::Unavailable,
            CollectorReply::Cancelled,
            CollectorReply::Stall,
        ] {
            check_export_reply(
                protocol,
                reply,
                ExpectedExport {
                    skip_following: true,
                    ..FAILED_EXPORT
                },
            )
            .await;
        }
    }
    check_export_reply(
        Protocol::HttpProtobuf,
        CollectorReply::MalformedProtobuf,
        FAILED_EXPORT,
    )
    .await;
    check_export_reply(
        Protocol::HttpProtobuf,
        CollectorReply::StallBody,
        ExpectedExport {
            skip_following: true,
            ..FAILED_EXPORT
        },
    )
    .await;
}

#[tokio::test]
async fn grpc_and_http_rejected_context_reannounces_only_on_future_data_with_same_identity() {
    for protocol in [Protocol::Grpc, Protocol::HttpProtobuf] {
        let (config, collector, _stop) = otlp_collector(protocol).await;
        let idle = config.flush_interval * 3;
        collector.set_reply("pq.context", CollectorReply::Partial(1, "rejected context"));
        let recorder = Recorder::start(config).unwrap();
        wait_until(|| family(&recorder, "pq.context").export_rejected == 1).await;
        tokio::time::sleep(idle).await;
        assert_eq!(collector.requests.lock().unwrap().len(), 1);
        assert_eq!(family(&recorder, "pq.context").export_unconfirmed, 0);

        emit_sample(&recorder, "pq.aggregate_received");
        wait_until(|| family(&recorder, "pq.aggregate_received").dropped == 1).await;
        assert_eq!(collector.requests.lock().unwrap().len(), 2);
        assert_eq!(family(&recorder, "pq.context").export_rejected, 2);
        assert_eq!(family(&recorder, "pq.context").dropped, 0);

        collector.set_reply("pq.context", CollectorReply::Partial(0, "context warning"));
        emit_sample(&recorder, "pq.aggregate_received");
        wait_until(|| family(&recorder, "pq.aggregate_received").export_unconfirmed == 1).await;
        assert_eq!(family(&recorder, "pq.context").export_unconfirmed, 1);
        assert_eq!(recorder.snapshot().export_warnings, 1);
        assert_eq!(recorder.snapshot().export_errors, 0);

        collector.set_reply("pq.aggregate_received", CollectorReply::Unavailable);
        emit_sample(&recorder, "pq.aggregate_received");
        wait_until(|| family(&recorder, "pq.aggregate_received").dropped == 2).await;
        collector.set_reply("pq.aggregate_received", CollectorReply::Full);
        collector.set_reply("pq.context", CollectorReply::Partial(1, "rejected replay"));
        emit_sample(&recorder, "pq.aggregate_received");
        assert!(recorder.shutdown(Duration::from_secs(2)).await);

        let context = family(&recorder, "pq.context");
        assert_eq!(context.generated, 1);
        assert_eq!(context.export_rejected, 3);
        assert_eq!(context.dropped, 0);
        assert_eq!(context.export_unconfirmed, 1);
        assert_eq!(recorder.snapshot().export_errors, 1);

        let receipts = family(&recorder, "pq.aggregate_received");
        assert_eq!(receipts.generated, 4);
        assert_eq!(receipts.dropped, 2);
        assert_eq!(receipts.export_unconfirmed, 2);
        assert_eq!(receipts.export_rejected, 0);

        let requests = collector.requests.lock().unwrap();
        assert_eq!(requests.len(), 7);
        for index in [1, 2, 5] {
            assert_eq!(requests[0], requests[index]);
        }
        assert_eq!(reconstruct(&requests[0])[0]["event_seq"], 0);
        assert_eq!(reconstruct(&requests[3])[0]["event_seq"], 2);
        assert_eq!(reconstruct(&requests[4])[0]["event_seq"], 3);
        assert_eq!(reconstruct(&requests[6])[0]["event_seq"], 4);
    }
}

#[tokio::test]
async fn grpc_and_http_unacknowledged_context_counts_one_terminal_drop() {
    for protocol in [Protocol::Grpc, Protocol::HttpProtobuf] {
        let (config, collector, _stop) = otlp_collector(protocol).await;
        collector.set_reply("pq.context", CollectorReply::Partial(1, "rejected context"));
        let recorder = Recorder::start(config).unwrap();
        wait_until(|| family(&recorder, "pq.context").export_rejected == 1).await;
        emit_sample(&recorder, "pq.aggregate_received");
        wait_until(|| family(&recorder, "pq.context").export_rejected == 2).await;
        assert!(recorder.shutdown(Duration::from_secs(2)).await);

        assert_eq!(collector.requests.lock().unwrap().len(), 2);
        let context = family(&recorder, "pq.context");
        assert_eq!(context.generated, 1);
        assert_eq!(context.export_rejected, 2);
        assert_eq!(context.export_unconfirmed, 0);
        assert_eq!(context.dropped, 1);
        assert_eq!(recorder.snapshot().export_errors, 0);
    }
}

#[tokio::test]
async fn exporter_health_initializes_registered_series_at_startup() {
    let (config, _collector, _stop) = otlp_collector(Protocol::Grpc).await;
    let recorder = Recorder::start(config).unwrap();
    let metrics = metrics::gather();
    for name in [
        "pq_measurement_generated_total",
        "pq_measurement_dropped_total",
        "pq_measurement_export_unconfirmed_total",
        "pq_measurement_export_rejected_total",
    ] {
        let metric = metrics
            .iter()
            .find(|metric| metric.get_name() == name)
            .unwrap();
        let mut events: Vec<_> = metric
            .get_metric()
            .iter()
            .map(|series| series.get_label()[0].get_value())
            .collect();
        events.sort_unstable();
        let mut expected = EVENT_NAMES;
        expected.sort_unstable();
        assert_eq!(events, expected, "{name}");
        let unused_family = metric
            .get_metric()
            .iter()
            .find(|series| series.get_label()[0].get_value() == "pq.validation_batch")
            .unwrap();
        assert_eq!(unused_family.get_counter().get_value(), 0.0, "{name}");
    }
    for name in [
        "pq_measurement_export_errors_total",
        "pq_measurement_export_warnings_total",
    ] {
        assert!(metrics.iter().any(|metric| metric.get_name() == name));
    }
    let unused_family = family(&recorder, "pq.validation_batch");
    assert_eq!(unused_family.generated, 0);
    assert_eq!(unused_family.dropped, 0);
    assert_eq!(unused_family.export_unconfirmed, 0);
    assert_eq!(unused_family.export_rejected, 0);
    assert!(recorder.shutdown(Duration::from_secs(2)).await);
}

#[tokio::test]
async fn global_hook_lifecycles_export_real_canonical_records() {
    let (endpoint, collector, stop) = collector().await;
    let mut c = config(&endpoint);
    c.context_data["aggregate_transports"] = crate::client::aggregate_context(
        true,
        crate::client::AggregateTransports {
            gossipsub: true,
            waggle: Some((Duration::from_millis(250), Duration::from_millis(100))),
            wap: true,
            covering_proof: Some(crate::wap::Strategy::Parallel),
        },
    );
    c.context_data["wap"] = crate::wap::context(true);
    c.context_data["wap"]["acceleration"] = crate::wap::Strategy::Parallel.context();
    c.wap_enabled = true;
    c.cl_context_data = Some(crate::cl::context(
        &format!("0x{:064x}", 1),
        0,
        Duration::from_secs(12),
        "test-commit",
        "test-node",
        true,
    ));
    let recorder = Recorder::start(c).unwrap();
    install_global(recorder)
        .map_err(|_| "already initialized")
        .unwrap();
    let recorder = global().unwrap().clone();
    crate::cl::exercise_test_lifecycle();
    crate::cl::exercise_test_stages().await;
    crate::cl::exercise_test_registry_regressions();
    crate::gossip::exercise_test_lifecycle();
    crate::gossip::exercise_test_observation_loss();
    let captured_received = crate::gossip::exercise_test_unlocked_emission();
    crate::gossip::exercise_test_eviction_and_full_export_queue();
    let (handoff_owner, handoff_operation) = crate::handoff::exercise_test_ownership();
    crate::waggle::exercise_export().await;
    crate::wap::exercise_duties();

    let proposal_key = duty::proposal_key(100);
    let deadline = recorder.point().unix_ns.parse::<u64>().unwrap() + 1_000_000_000;
    let owner = duty::schedule(
        proposal_key.clone(),
        json!({"kind":"proposal","slot":100,"scheduled_publish_unix_ns":deadline.to_string()}),
        Some(1),
    )
    .unwrap();
    let workload = json!({"kind":"merge","purpose":"proposal_preparation","proposal_slot":100,"vote_slots":[98],"sequence":owner.0});
    let plan = proof::Plan::new(Mode::Production, workload.clone(), Some(owner.clone())).unwrap();
    plan.messages([([1; 32], 98)]);
    let mut call = proof::Call::start(2, 0, &[[1; 32]]).unwrap();
    call.backend_finished();
    call.returned(100);
    // The first output becomes an intermediate input; the second output is installed.
    let mut call = proof::Call::start(2, 1, &[[1; 32]]).unwrap();
    call.backend_finished();
    call.returned(110);
    let selected = plan.ready("proposal").unwrap();
    drop(plan);
    let selection = recorder.point();
    duty::details(
        &proposal_key,
        json!({"selection_time":selection,"parent_root":format!("0x{}","11".repeat(32)),"selected_operations":[selected],"reused_messages":[]}),
    );
    duty::published(
        100,
        None,
        &recorder.reference(),
        &selection,
        &recorder.point(),
        true,
    );

    let failed_key = duty::proposal_key(101);
    let failed_owner = duty::schedule(
        failed_key.clone(),
        json!({"kind":"proposal","slot":101,"scheduled_publish_unix_ns":deadline.to_string()}),
        Some(2),
    )
    .unwrap();
    let mut failure_workload = workload.clone();
    failure_workload["proposal_slot"] = json!(101);
    failure_workload["sequence"] = json!(failed_owner.0);
    let plan = proof::Plan::new(Mode::Production, failure_workload, Some(failed_owner)).unwrap();
    let mut call = proof::Call::start(2, 0, &[[1; 32]]).unwrap();
    call.backend_finished();
    drop(call);
    drop(plan);
    duty::complete(&failed_key, "failed", "backend_error", None);

    let committee_key = duty::committee_key(102, 0, 0);
    let committee_owner=duty::schedule(committee_key.clone(),json!({"kind":"committee","slot":102,"collection_unix_ns":deadline.to_string(),"scheduled_publish_unix_ns":(deadline+1_500_000_000).to_string(),"committee_index":0,"committee_members":512,"committees_per_slot":16}),Some(3)).unwrap();
    let plan=proof::Plan::new(Mode::Production,json!({"kind":"committee","purpose":"committee_duty","vote_slot":102,"committee_index":0,"committee_members":512,"committees_per_slot":16,"signatures":128}),Some(committee_owner)).unwrap();
    let mut call = proof::Call::start(0, 128, &[[2; 32]]).unwrap();
    call.backend_finished();
    call.returned(100);
    plan.ready("committee");
    drop(plan);
    duty::details(
        &committee_key,
        json!({"collection_closed":recorder.point(),"available_signers":150,"selected_signers":128}),
    );
    duty::complete(&committee_key, "suppressed", "already_covered", None);

    // No invented duty for shared cached work, including a hybrid proof + raw-signature call.
    let plan=proof::Plan::new(Mode::Production,json!({"kind":"merge","purpose":"reusable_preparation","vote_slots":[103],"sequence":recorder.reference()}),None).unwrap();
    let mut call = proof::Call::start(1, 1, &[[3; 32]]).unwrap();
    call.backend_finished();
    call.returned(90);
    plan.ready("reusable");
    drop(plan);

    // A reorg may change committee membership without changing schedule/geometry.
    let replacement_key = duty::proposal_key(105);
    let replacement_schedule =
        json!({"kind":"proposal","slot":105,"scheduled_publish_unix_ns":deadline.to_string()});
    let first = duty::schedule(
        replacement_key.clone(),
        replacement_schedule.clone(),
        Some(5),
    )
    .unwrap();
    duty::complete(&replacement_key, "superseded", "reorg", None);
    let replacement =
        duty::schedule(replacement_key.clone(), replacement_schedule, Some(5)).unwrap();
    assert_eq!(first.0, replacement.0);
    assert_eq!(replacement.1, first.1 + 1);
    assert_eq!(duty::get(&replacement_key), Some(replacement));
    duty::complete(&replacement_key, "cancelled", "reorg", None);

    let submitted_key = duty::proposal_key(106);
    let submitted_owner = duty::schedule(
        submitted_key.clone(),
        json!({"kind":"proposal","slot":106,"scheduled_publish_unix_ns":deadline.to_string()}),
        Some(6),
    )
    .unwrap();
    duty::submitted(&submitted_key);
    duty::complete(&submitted_key, "failed", "other", None);
    assert_eq!(duty::get(&submitted_key), Some(submitted_owner));
    let published_at = recorder.point();
    duty::proposal_published(106, &published_at, &recorder.point(), true);
    assert!(duty::get(&submitted_key).is_none());

    // A successful publication after its nominal target is still published, with no late flag.
    for (slot, offset) in [(110, -1i128), (111, 0), (112, 1)] {
        let point = recorder.point();
        let target = point.unix_ns.parse::<i128>().unwrap() - offset;
        let key = duty::proposal_key(slot);
        duty::schedule(
            key,
            json!({"kind":"proposal","slot":slot,
            "scheduled_publish_unix_ns":target.to_string()}),
            Some(slot),
        )
        .unwrap();
        duty::proposal_published(slot, &point, &recorder.point(), true);
    }
    let expired_key = duty::proposal_key(113);
    let expiry = Duration::from_secs(123);
    duty::schedule(
        expired_key.clone(),
        json!({"kind":"proposal","slot":113,
        "scheduled_publish_unix_ns":"120000000000"}),
        Some(113),
    )
    .unwrap();
    // Invalid attempts cannot close the duty or emit a malformed completion.
    duty::complete(&expired_key, "missed_deadline", "deadline", None);
    duty::complete(&expired_key, "failed", "other", Some(expiry));
    assert!(duty::get(&expired_key).is_some());
    duty::complete(&expired_key, "missed_deadline", "deadline", Some(expiry));
    assert!(duty::get(&expired_key).is_none());

    // The actual suppression observation arrives after the nominal broadcast deadline.
    let suppressed_key = duty::committee_key(107, 1, 0);
    let other_key = duty::committee_key(107, 2, 0);
    let mut schedule = json!({"kind":"committee","slot":107,"collection_unix_ns":"1","scheduled_publish_unix_ns":"2","committee_index":1,"committee_members":128,"committees_per_slot":16});
    let suppressed_owner =
        duty::schedule(suppressed_key.clone(), schedule.clone(), Some(7)).unwrap();
    schedule["committee_index"] = json!(2);
    let other_owner = duty::schedule(other_key.clone(), schedule, Some(7)).unwrap();
    assert!(duty::keys_for_validators(&[7], "committee").is_empty());
    duty::submitted(&suppressed_key);
    duty::committee_suppressed(107, 1, 7);
    duty::committee_suppressed(107, 1, 7);
    assert!(duty::get(&suppressed_key).is_none());
    assert_eq!(duty::get(&other_key), Some(other_owner));

    // A completed blocking call is only ready once the waiting consumer accepts it.
    for accept in [true, false] {
        let plan=proof::Plan::new(Mode::Production,json!({"kind":"merge","purpose":"reusable_preparation","vote_slots":[104],"sequence":recorder.reference()}),None).unwrap();
        let mut call = proof::Call::start(2, 0, &[[4; 32]]).unwrap();
        call.starting();
        call.backend_finished();
        call.returned(100);
        let completion = plan.take_completion().unwrap();
        drop(plan);
        if accept {
            completion.ready("reusable");
        } else {
            drop(completion);
        }
    }

    crate::cl::exercise_test_queued_admission();
    assert!(recorder.shutdown(Duration::from_secs(5)).await);
    let records: Vec<_> = collector
        .requests
        .lock()
        .unwrap()
        .iter()
        .flat_map(reconstruct)
        .collect();
    crate::cl::check_test_records(&records);
    crate::cl::check_test_queued_admission(&records);
    crate::cl::check_registry_regression_records(&records);
    crate::waggle::check_export(&records);
    crate::wap::check_duties(&records);
    for record in &records {
        assert_eq!(record["schema_version"], "eth.telemetry/0.6");
        if record["event_name"] == "pq.duty_completed" {
            assert!(record["data"].get("late").is_none());
            assert_eq!(
                record["data"].get("deadline_unix_ns").is_some(),
                record["data"]["outcome"] == "missed_deadline"
            );
        }
    }
    for (slot, offset) in [(110, -1i128), (111, 0), (112, 1)] {
        let scheduled = records
            .iter()
            .find(|r| r["event_name"] == "pq.duty_scheduled" && r["data"]["slot"] == slot)
            .unwrap();
        let done = records
            .iter()
            .find(|r| r["event_name"] == "pq.duty_completed" && r["data"]["slot"] == slot)
            .unwrap();
        assert_eq!(done["data"]["outcome"], "published");
        assert_eq!(
            done["data"]["published_at"]["unix_ns"]
                .as_str()
                .unwrap()
                .parse::<i128>()
                .unwrap()
                - scheduled["data"]["scheduled_publish_unix_ns"]
                    .as_str()
                    .unwrap()
                    .parse::<i128>()
                    .unwrap(),
            offset
        );
    }
    let expired = records
        .iter()
        .find(|r| r["event_name"] == "pq.duty_completed" && r["data"]["slot"] == 113)
        .unwrap();
    assert_eq!(expired["data"]["deadline_unix_ns"], "123000000000");
    assert_eq!(expired["data"]["reason"], "deadline");

    assert_eq!(
        records
            .iter()
            .filter(|r| r["event_name"] == "pq.aggregate_received")
            .filter(|r| r["data"]["message"]["transport"] == "gossipsub")
            .count(),
        15
    );
    assert_eq!(
        records
            .iter()
            .filter(|r| r["event_name"] == "pq.aggregate_processed")
            .filter(|r| r["data"]["message"]["transport"] == "gossipsub")
            .count(),
        18
    );
    let processed = |number| {
        records
            .iter()
            .find(|record| {
                record["event_name"] == "pq.aggregate_processed"
                    && record["data"]["message"]["gossip_message_id"] == format!("0x{number:040x}")
            })
            .unwrap()
    };
    assert_eq!(processed(1)["data"]["metadata_status"], "decoded");
    assert_eq!(
        processed(1)["data"]["vote"]["aggregation_bits"],
        json!({"bit_length":10,"ssz":"0x0906"})
    );
    assert_eq!(processed(1)["data"]["vote"]["signers"], 3);
    assert_eq!(
        processed(1)["data"]["vote"]["committee"],
        json!({"members":10,"state_root":{"missing":"not_exposed"}})
    );
    assert_eq!(
        processed(1)["data"]["sizes"],
        json!({"ssz_bytes":500,"proof_bytes":100,"compressed_payload_bytes":{"missing":"not_exposed"}})
    );
    assert_eq!(processed(2)["data"]["metadata_status"], "malformed");
    assert!(processed(2)["data"].get("vote").is_none());
    assert_eq!(processed(3)["data"]["metadata_status"], "decoded");
    assert_eq!(processed(4)["data"]["metadata_status"], "decoded");
    let reprocessed: Vec<_> = records
        .iter()
        .filter(|r| {
            r["event_name"] == "pq.aggregate_processed"
                && r["data"]["message"]["gossip_message_id"] == format!("0x{:040x}", 5)
        })
        .collect();
    assert_eq!(reprocessed.len(), 2);
    assert_eq!(
        reprocessed[0]["data"]["receipt_attempt"],
        reprocessed[1]["data"]["receipt_attempt"]
    );
    assert_eq!(reprocessed[0]["data"]["vote"]["committee"]["members"], 11);
    assert_eq!(reprocessed[1]["data"]["vote"]["committee"]["members"], 10);
    assert_eq!(
        reprocessed[0]["data"]["vote"]["aggregation_bits"],
        reprocessed[1]["data"]["vote"]["aggregation_bits"]
    );
    for number in [301, 302] {
        let id = format!("0x{number:040x}");
        let receipts: Vec<_> = records
            .iter()
            .filter(|r| {
                r["event_name"] == "pq.aggregate_received"
                    && r["data"]["message"]["gossip_message_id"] == id
            })
            .collect();
        let terminals: Vec<_> = records
            .iter()
            .filter(|r| {
                r["event_name"] == "pq.aggregate_processed"
                    && r["data"]["message"]["gossip_message_id"] == id
            })
            .collect();
        assert_eq!(receipts.len(), 1);
        assert_eq!(receipts[0]["data"]["received"], json!(captured_received));
        assert_eq!(receipts[0]["timestamp_unix_ns"], captured_received.unix_ns);
        assert_eq!(terminals.len(), if number == 301 { 1 } else { 2 });
        for terminal in &terminals {
            assert_eq!(
                terminal["data"]["receipt_attempt"],
                receipts[0]["data"]["attempt"]
            );
            assert!(
                terminal["data"]["started"]["mono_ns"]
                    .as_str()
                    .unwrap()
                    .parse::<u64>()
                    .unwrap()
                    >= receipts[0]["data"]["received"]["mono_ns"]
                        .as_str()
                        .unwrap()
                        .parse::<u64>()
                        .unwrap()
            );
        }
        assert_eq!(
            terminals
                .iter()
                .filter(|r| r["data"]["pool_outcome"] == "inserted")
                .count(),
            1
        );
        if number == 301 {
            assert!(
                terminals[0]["event_seq"].as_u64().unwrap()
                    < receipts[0]["event_seq"].as_u64().unwrap()
            );
        }
        if number == 302 {
            let original = terminals
                .iter()
                .find(|r| r["data"]["pool_outcome"] == "inserted")
                .unwrap();
            let retry = terminals
                .iter()
                .find(|r| r["data"]["pool_outcome"] == "already_available")
                .unwrap();
            assert_eq!(original["data"]["vote"], retry["data"]["vote"]);
            assert_eq!(original["data"]["sizes"], retry["data"]["sizes"]);
            assert_eq!(original["data"]["vote"]["slot"], 302);
            assert_eq!(original["data"]["vote"]["committee"]["members"], 2048);
            assert_eq!(
                original["data"]["vote"]["aggregation_bits"],
                json!({"bit_length":2048,"ssz":format!("0x{}01", "ff".repeat(256))})
            );
            assert!(
                original["timestamp_unix_ns"]
                    .as_str()
                    .unwrap()
                    .parse::<u64>()
                    .unwrap()
                    < retry["data"]["started"]["unix_ns"]
                        .as_str()
                        .unwrap()
                        .parse::<u64>()
                        .unwrap()
            );
            assert!(original["event_seq"].as_u64().unwrap() > retry["event_seq"].as_u64().unwrap());
            assert_eq!(
                terminals
                    .iter()
                    .filter(|r| r["data"]["pool_outcome"] == "already_available")
                    .count(),
                1
            );
            assert_ne!(
                terminals[0]["data"]["attempt"],
                terminals[1]["data"]["attempt"]
            );
        }
    }
    let published = records
        .iter()
        .find(|r| {
            r["event_name"] == "pq.aggregate_publication"
                && r["data"]["message"]["gossip_message_id"] == format!("0x{}", "0a".repeat(20))
        })
        .unwrap();
    assert_eq!(published["data"]["sizes"]["compressed_payload_bytes"], 450);
    assert_eq!(published["data"]["result"]["outcome"], "accepted");
    assert_eq!(
        published["data"]["handoff_admission"]["outcome"],
        "accepted"
    );
    let publication_ns = |field: &str| {
        published["data"][field]["mono_ns"]
            .as_str()
            .unwrap()
            .parse::<u64>()
            .unwrap()
    };
    assert!(publication_ns("handoff") <= publication_ns("invoked"));
    assert!(publication_ns("invoked") <= publication_ns("origin_dispatch"));
    assert_eq!(
        published["data"]["vote"]["aggregation_bits"],
        processed(1)["data"]["vote"]["aggregation_bits"]
    );
    assert!(
        records
            .iter()
            .filter(|r| r["event_name"] == "pq.aggregate_received")
            .all(|r| r["data"].get("vote").is_none() && r["data"].get("sizes").is_none())
    );
    assert_eq!(processed(201)["data"]["started"]["missing"], "not_exposed");
    assert!(processed(201)["data"]["finished"]["mono_ns"].is_string());
    assert_eq!(processed(201)["data"]["pool_outcome"], "inserted");
    assert!(processed(202)["data"]["started"]["mono_ns"].is_string());
    assert_eq!(processed(202)["data"]["finished"]["missing"], "not_exposed");
    assert_eq!(processed(202)["data"]["pool_outcome"], "not_inserted");
    assert_eq!(processed(202)["data"]["reason"], "none");
    assert_eq!(processed(202)["data"]["pool_reason"], "queue_full");
    assert_eq!(processed(202)["data"]["usable"]["missing"], "not_reached");
    let retry_records: Vec<_> = records
        .iter()
        .filter(|record| {
            record["event_name"] == "pq.aggregate_processed"
                && record["data"]["message"]["gossip_message_id"] == format!("0x{:040x}", 203)
        })
        .collect();
    assert_eq!(retry_records.len(), 2);
    assert!(
        retry_records
            .iter()
            .any(|record| record["data"]["pool_outcome"] == "inserted")
    );
    assert!(
        !records
            .iter()
            .any(|record| record["event_name"] == "pq.aggregate_processed"
                && record["data"]["message"]["gossip_message_id"] == format!("0x{:040x}", 204))
    );
    let suppressed: Vec<_> = records
        .iter()
        .filter(|record| {
            record["event_name"] == "pq.duty_completed"
                && record["data"]["duty"] == json!(suppressed_owner.0)
        })
        .collect();
    assert_eq!(suppressed.len(), 1);
    assert_eq!(suppressed[0]["data"]["outcome"], "suppressed");
    let completed: Vec<_> = records
        .iter()
        .filter(|r| r["event_name"] == "pq.operation_completed")
        .collect();
    assert_eq!(completed.len(), 8);
    let handed_off = completed
        .iter()
        .find(|event| event["data"]["operation"] == json!(handoff_operation))
        .unwrap();
    assert_eq!(handed_off["data"]["duty"], json!(handoff_owner));
    let duty_terminals: Vec<_> = records
        .iter()
        .filter(|event| {
            event["event_name"] == "pq.duty_completed"
                && event["data"]["duty"] == json!(handoff_owner)
        })
        .collect();
    assert_eq!(duty_terminals.len(), 1);
    assert_eq!(duty_terminals[0]["data"]["outcome"], json!("published"));
    let discarded = completed
        .iter()
        .find(|r| r["data"]["outcome"] == "discarded_late")
        .unwrap();
    assert_eq!(discarded["data"]["ready"], json!({"missing":"not_reached"}));
    assert!(discarded["data"]["backend_finished"]["mono_ns"].is_string());
    assert_eq!(
        completed
            .iter()
            .filter(|r| r["data"]["outcome"] == "failed")
            .count(),
        1
    );
    for completion in completed {
        let admission = records
            .iter()
            .find(|r| {
                r["event_name"] == "pq.operation_admitted"
                    && r["data"]["operation"] == completion["data"]["operation"]
            })
            .unwrap();
        assert_eq!(admission["data"]["queued"], completion["data"]["queued"]);
        assert_eq!(
            admission["data"]["workload"],
            completion["data"]["workload"]
        );
    }
    for (name, counts) in recorder.snapshot().families {
        assert_eq!(
            counts.dropped,
            u64::from(matches!(
                name,
                "pq.aggregate_received" | "pq.aggregate_processed" | "eth.cl.object_processed"
            ))
        );
    }
    // A refused submission keeps its before-send stamp and reports the refusal as admission.
    for (number, reason) in [(3, "queue_full"), (401, "queue_full"), (402, "shutdown")] {
        let data = &processed(number)["data"];
        assert_eq!(data["outcome"], "not_reached");
        assert_eq!(data["reason"], "none");
        assert!(data.get("decision_stage").is_none());
        assert_eq!(data["admission"]["outcome"], "rejected");
        assert_eq!(data["admission"]["reason"], reason);
        assert_eq!(data["admission"]["at"], data["closed"]["at"]);
        assert!(data["submitted"]["mono_ns"].is_string());
        assert_eq!(data["started"]["missing"], "not_reached");
        assert_eq!(data["closed"]["cause"], "resolved");
    }
    assert_eq!(
        processed(1)["data"]["admission"],
        json!({"outcome":"accepted","at":{"missing":"not_exposed"}})
    );
    assert_eq!(processed(1)["data"]["decision_stage"], "validation");
    assert_eq!(
        processed(2)["data"]["admission"],
        json!({"outcome":"not_reached"})
    );
    assert_eq!(processed(2)["data"]["submitted"]["missing"], "not_reached");
    assert_eq!(processed(4)["data"]["outcome"], "dropped");
    assert_eq!(processed(7)["data"]["outcome"], "accepted");
    assert_eq!(processed(7)["data"]["pool_outcome"], "error");
    assert_eq!(processed(7)["data"]["pool_reason"], "pool_error");
    assert_eq!(processed(7)["data"]["usable"]["missing"], "not_reached");
    assert!(records.iter().any(|record| {
        record["event_name"] == "pq.aggregate_publication"
            && record["data"]["result"]["outcome"] == "failed"
            && record["data"]["result"]["reason"] == "no_peers"
    }));
    assert_eq!(processed(4)["data"]["admission"]["outcome"], "accepted");
    // A deferred retry discarded before its ready callback never reached a second submission.
    let discarded_retry = records
        .iter()
        .find(|record| {
            record["event_name"] == "pq.aggregate_processed"
                && record["data"]["message"]["gossip_message_id"] == format!("0x{:040x}", 6)
                && record["data"]["outcome"] == "cancelled"
        })
        .unwrap();
    assert_eq!(
        discarded_retry["data"]["admission"],
        json!({"outcome":"not_reached"})
    );
    for record in records.iter().filter(|record| {
        matches!(
            record["event_name"].as_str(),
            Some("pq.aggregate_processed" | "pq.aggregate_publication")
        )
    }) {
        assert_eq!(
            record["timestamp_unix_ns"],
            record["data"]["closed"]["at"]["unix_ns"]
        );
        assert_eq!(record["data"]["closed"]["cause"], "resolved");
    }
    let failed_publication = records
        .iter()
        .find(|record| {
            record["event_name"] == "pq.aggregate_publication"
                && record["data"]["message"]["missing"] == "not_created"
        })
        .unwrap();
    assert_eq!(failed_publication["data"]["result"]["outcome"], "failed");
    assert_eq!(failed_publication["data"]["result"]["stage"], "network");
    if let Ok(path) = std::env::var("PQ_MEASUREMENT_HOOK_CAPTURE") {
        let pq: Vec<_> = records
            .iter()
            .filter(|r| r["event_name"].as_str().unwrap().starts_with("pq."))
            .collect();
        let cl: Vec<_> = records
            .iter()
            .filter(|r| r["event_name"].as_str().unwrap().starts_with("eth.cl."))
            .collect();
        std::fs::write(
            format!("{path}.cl.json"),
            serde_json::to_vec_pretty(&cl).unwrap(),
        )
        .unwrap();
        // The exported `error.type` of every record (asserted equal to the wire attribute in
        // `reconstruct`), for comparison with the specification's reference projection.
        let error_types: Vec<_> = records
            .iter()
            .map(|record| {
                let parsed: Record = serde_json::from_value(record.clone()).unwrap();
                json!({"event_seq":record["event_seq"],"error_type":transport::error_type(&parsed)})
            })
            .collect();
        std::fs::write(
            format!("{path}.error_types.json"),
            serde_json::to_vec_pretty(&error_types).unwrap(),
        )
        .unwrap();
        std::fs::write(path, serde_json::to_vec_pretty(&pq).unwrap()).unwrap();
    }
    let _ = stop.send(());
}

#[test]
fn traffic_buckets_are_half_open_and_distinguish_zero_missing_and_duplicates() {
    use traffic::*;
    let start = Point {
        process_id: uuid::Uuid::new_v4().to_string(),
        unix_ns: "1800000000000000000".into(),
        mono_ns: "1000000000".into(),
    };
    let rx = Scope {
        code_location: "test:pre_dedup_decoder".into(),
        payload_encoding: Encoding::Compressed,
        copy_basis: CopyBasis::AllReceivedCopies,
    };
    let mut window = Window::new(
        "aggregate-topic".into(),
        start.clone(),
        rx,
        Scope::unavailable("test:no_tx_copy_hook"),
    )
    .unwrap();
    assert!(window.observe(Direction::Rx, &start, 500));
    assert!(window.observe(Direction::Rx, &start, 500)); // A duplicate is still another received copy.
    let mut next = start.clone();
    next.mono_ns = "1100000000".into();
    assert!(window.observe(Direction::Rx, &next, 100));
    next.mono_ns = "2000000000".into();
    assert!(!window.observe(Direction::Rx, &next, 100));
    window.mark_not_observed(Direction::Rx, 3);
    let data = window.data();
    assert_eq!(data["buckets"].as_array().unwrap().len(), 10);
    assert_eq!(
        data["buckets"][0]["rx"],
        json!({"payload_bytes":1000,"message_copies":2})
    );
    assert_eq!(data["buckets"][1]["rx"]["message_copies"], json!(1));
    assert_eq!(data["buckets"][2]["rx"]["message_copies"], json!(0));
    assert_eq!(data["buckets"][3]["rx"], json!({"missing":"not_observed"}));
    assert_eq!(data["buckets"][0]["tx"], json!({"missing":"not_exposed"}));
}

#[tokio::test]
async fn complete_traffic_windows_round_trip_through_real_collector() {
    use traffic::{CopyBasis, Direction, Encoding, Limits, Scope, Topic};
    let (endpoint, collector, stop) = collector().await;
    let recorder = Recorder::start(config(&endpoint)).unwrap();
    let topic = "/eth2/01234567/beacon_aggregate_and_proof/ssz_snappy";
    let counters = traffic::Collector::new(
        recorder.clone(),
        vec![Topic {
            name: topic.into(),
            rx_scope: Scope {
                code_location: "test decoder delivery before filtering".into(),
                payload_encoding: Encoding::Compressed,
                copy_basis: CopyBasis::AllReceivedCopies,
            },
            tx_scope: Scope {
                code_location: "test successful peer queue insertion".into(),
                payload_encoding: Encoding::Compressed,
                copy_basis: CopyBasis::PerRecipient,
            },
        }],
        Limits::default(),
    )
    .unwrap();
    counters.observe(Direction::Rx, topic, 300);
    counters.observe(Direction::Rx, topic, 300);
    counters.observe(Direction::Rx, topic, 0);
    counters.observe(Direction::Tx, topic, 300);
    counters.observe(Direction::Rx, "untrusted-topic", 999);
    assert_eq!(family(&recorder, "pq.aggregate_traffic").generated, 0);
    tokio::time::sleep(Duration::from_millis(1100)).await;
    counters.tick();
    counters.shutdown();
    assert!(recorder.shutdown(Duration::from_secs(2)).await);
    let records: Vec<_> = collector
        .requests
        .lock()
        .unwrap()
        .iter()
        .flat_map(reconstruct)
        .collect();
    let traffic: Vec<_> = records
        .iter()
        .filter(|record| record["event_name"] == "pq.aggregate_traffic")
        .collect();
    assert!(!traffic.is_empty());
    let mut rx_bytes = 0;
    let mut rx_copies = 0;
    let mut tx_bytes = 0;
    let mut tx_copies = 0;
    for record in traffic {
        assert_eq!(record["data"]["topic"], topic);
        let start = record["data"]["window_start"]["unix_ns"]
            .as_str()
            .unwrap()
            .parse::<u64>()
            .unwrap();
        let close = record["timestamp_unix_ns"]
            .as_str()
            .unwrap()
            .parse::<u64>()
            .unwrap();
        assert_eq!(close - start, traffic::WINDOW_NS);
        let buckets = record["data"]["buckets"].as_array().unwrap();
        assert_eq!(buckets.len(), 10);
        for bucket in buckets {
            rx_bytes += bucket["rx"]["payload_bytes"].as_u64().unwrap();
            rx_copies += bucket["rx"]["message_copies"].as_u64().unwrap();
            tx_bytes += bucket["tx"]["payload_bytes"].as_u64().unwrap();
            tx_copies += bucket["tx"]["message_copies"].as_u64().unwrap();
        }
    }
    assert_eq!((rx_bytes, rx_copies, tx_bytes, tx_copies), (600, 3, 300, 1));
    assert_eq!(family(&recorder, "pq.aggregate_traffic").dropped, 0);
    if let Ok(path) = std::env::var("PQ_MEASUREMENT_TRAFFIC_CAPTURE") {
        let pq: Vec<_> = records
            .iter()
            .filter(|r| r["event_name"].as_str().unwrap().starts_with("pq."))
            .collect();
        let cl: Vec<_> = records
            .iter()
            .filter(|r| r["event_name"].as_str().unwrap().starts_with("eth.cl."))
            .collect();
        std::fs::write(
            format!("{path}.cl.json"),
            serde_json::to_vec_pretty(&cl).unwrap(),
        )
        .unwrap();
        std::fs::write(path, serde_json::to_vec_pretty(&pq).unwrap()).unwrap();
    }
    let _ = stop.send(());
}

#[tokio::test]
#[ignore = "manual traffic callback microbenchmark; excludes export and full-node concurrency"]
async fn measure_complete_copy_callback_overhead() {
    use traffic::{CopyBasis, Direction, Encoding, Limits, Scope, Topic};
    let recorder = Recorder::start(config("http://127.0.0.1:1")).unwrap();
    let name = "/eth2/01234567/beacon_aggregate_and_proof/ssz_snappy";
    let counters = traffic::Collector::new(
        recorder,
        vec![Topic {
            name: name.into(),
            rx_scope: Scope {
                code_location: "benchmark".into(),
                payload_encoding: Encoding::Compressed,
                copy_basis: CopyBasis::AllReceivedCopies,
            },
            tx_scope: Scope {
                code_location: "benchmark".into(),
                payload_encoding: Encoding::Compressed,
                copy_basis: CopyBasis::PerRecipient,
            },
        }],
        Limits::default(),
    )
    .unwrap();
    let samples = 1_000_000;
    let start = Instant::now();
    for _ in 0..samples {
        counters.observe(Direction::Rx, std::hint::black_box(name), 100_000);
    }
    eprintln!(
        "Complete-copy callback: {:.1} ns/copy (one topic, synthetic single task; excludes dependency TX topic clone, export and full-node contention)",
        start.elapsed().as_nanos() as f64 / f64::from(samples)
    );
}

#[tokio::test]
#[ignore = "manual actual SDK export to an operator-selected Weaver listener"]
async fn export_sdk_events_to_weaver() {
    let endpoint = std::env::var("PQ_MEASUREMENT_WEAVER_ENDPOINT")
        .expect("set the isolated listener endpoint");
    let recorder = Recorder::start(config(&endpoint)).unwrap();
    for example in examples() {
        if example.event_name == "pq.context" {
            continue;
        }
        let name = EVENT_NAMES
            .iter()
            .find(|name| **name == example.event_name)
            .unwrap();
        recorder.emit(name, &recorder.point(), example.mode, example.data);
    }
    assert!(recorder.shutdown(Duration::from_secs(10)).await);
    assert_eq!(recorder.snapshot().export_errors, 0);
    assert!(
        recorder
            .snapshot()
            .families
            .iter()
            .all(|(_, counts)| counts.dropped == 0)
    );
}

#[tokio::test]
async fn cl_only_export_does_not_generate_or_admit_pq_records() {
    let (endpoint, collector, stop) = collector().await;
    let mut cfg = config(&endpoint);
    cfg.pq_enabled = false;
    cfg.cl_context_data = Some(crate::cl::context(
        &format!("0x{:064x}", 1),
        0,
        Duration::from_secs(12),
        "test",
        "test-node",
        true,
    ));
    let recorder = Recorder::start(cfg).unwrap();
    assert!(!recorder.emit(
        "pq.aggregate_received",
        &recorder.point(),
        Mode::Production,
        json!({"test":true})
    ));
    assert!(recorder.emit(
        "eth.cl.object_received",
        &recorder.point(),
        Mode::Production,
        json!({"test":true})
    ));
    assert!(recorder.shutdown(Duration::from_secs(2)).await);
    let records = collector_records(&collector);
    assert_eq!(records.len(), 2);
    assert!(
        records
            .iter()
            .all(|r| r["event_name"].as_str().unwrap().starts_with("eth.cl."))
    );
    assert_eq!(records[0]["event_seq"], 0);
    assert_eq!(records[1]["event_seq"], 1);
    assert_eq!(family(&recorder, "pq.context").generated, 0);
    assert_eq!(family(&recorder, "pq.aggregate_received").generated, 0);
    let _ = stop.send(());
}

#[tokio::test]
async fn cl_context_rejection_does_not_drop_pq_and_replays_same_context_identity() {
    for protocol in [Protocol::Grpc, Protocol::HttpProtobuf] {
        let (mut cfg, collector, _stop) = otlp_collector(protocol).await;
        cfg.cl_context_data = Some(crate::cl::context(
            &format!("0x{:064x}", 1),
            0,
            Duration::from_secs(12),
            "test",
            "test-node",
            true,
        ));
        collector.set_reply(
            "eth.cl.context",
            CollectorReply::Partial(1, "CL unsupported"),
        );
        let recorder = Recorder::start(cfg).unwrap();
        wait_until(|| family(&recorder, "eth.cl.context").export_rejected == 1).await;
        emit_sample(&recorder, "pq.aggregate_received");
        assert!(recorder.emit(
            "eth.cl.object_received",
            &recorder.point(),
            Mode::Production,
            json!({"test":true})
        ));
        wait_until(|| family(&recorder, "eth.cl.object_received").dropped == 1).await;
        assert_eq!(
            family(&recorder, "pq.aggregate_received").export_unconfirmed,
            1
        );
        assert_eq!(family(&recorder, "pq.aggregate_received").dropped, 0);
        collector.set_reply("eth.cl.context", CollectorReply::Full);
        assert!(recorder.emit(
            "eth.cl.object_received",
            &recorder.point(),
            Mode::Production,
            json!({"test":true})
        ));
        assert!(recorder.shutdown(Duration::from_secs(2)).await);
        assert_eq!(family(&recorder, "eth.cl.context").generated, 1);
        assert_eq!(family(&recorder, "eth.cl.context").export_unconfirmed, 1);
        assert_eq!(
            family(&recorder, "eth.cl.object_received").export_unconfirmed,
            1
        );
        let records = collector_records(&collector);
        let contexts: Vec<_> = records
            .iter()
            .filter(|r| r["event_name"] == "eth.cl.context")
            .collect();
        assert_eq!(contexts.len(), 3);
        assert!(contexts.windows(2).all(|pair| pair[0] == pair[1]));
    }
}

#[test]
fn cl_published_examples_keep_lossless_wire_types() {
    let records: Vec<Record> =
        serde_json::from_str(include_str!("../tests/fixtures/cl.examples.json")).unwrap();
    for record in records {
        assert!(valid_body(&record.data, 65536));
        assert_eq!(
            reconstruct(&transport::request(&[&record])),
            vec![serde_json::to_value(&record).unwrap()]
        );
    }
}

#[tokio::test]
async fn bandwidth_context_rejection_isolated_from_pq_and_cl() {
    let (endpoint, sink, stop) = collector().await;
    let mut cfg = config(&endpoint);
    cfg.bandwidth_context_data = Some(json!({}));
    cfg.cl_context_data = Some(crate::cl::context(
        &format!("0x{:064x}", 1),
        0,
        Duration::from_secs(12),
        "test",
        "test-node",
        true,
    ));
    sink.set_reply(
        "eth.cl.traffic_context",
        CollectorReply::Partial(1, "test rejection"),
    );
    let recorder = Recorder::start(cfg).unwrap();
    for name in [
        "eth.cl.traffic_context",
        "pq.aggregate_received",
        "eth.cl.object_received",
    ] {
        recorder.emit(
            name,
            &recorder.point(),
            Mode::Production,
            json!({"transport_test":true}),
        );
    }
    wait_until(|| family(&recorder, "eth.cl.traffic_context").export_rejected == 1).await;
    sink.set_reply("eth.cl.traffic_context", CollectorReply::Full);
    recorder.emit(
        "eth.cl.traffic_context",
        &recorder.point(),
        Mode::Production,
        json!({"transport_test":true}),
    );
    assert!(recorder.shutdown(Duration::from_secs(2)).await);
    assert_eq!(family(&recorder, "pq.aggregate_received").dropped, 0);
    assert_eq!(family(&recorder, "eth.cl.object_received").dropped, 0);
    assert_eq!(
        family(&recorder, "pq.aggregate_received").export_unconfirmed,
        1
    );
    assert_eq!(
        family(&recorder, "eth.cl.object_received").export_unconfirmed,
        1
    );
    let traffic = family(&recorder, "eth.cl.traffic_context");
    assert_eq!(traffic.generated, 2);
    assert_eq!(traffic.dropped, 1);
    assert_eq!(traffic.export_unconfirmed, 1);
    let _ = stop.send(());
}

#[tokio::test]
async fn vote_context_rejection_isolated_by_context_id_and_recovers() {
    use crate::cl_votes::{Config as VoteConfig, Profile, Profiles};

    for protocol in [Protocol::Grpc, Protocol::HttpProtobuf] {
        for rejected in [Profile::Ptc, Profile::Attestation] {
            let accepted = if rejected == Profile::Ptc {
                Profile::Attestation
            } else {
                Profile::Ptc
            };
            let (mut cfg, collector, _stop) = otlp_collector(protocol).await;
            cfg.pq_enabled = false;
            cfg.vote_config = Some(VoteConfig {
                profiles: Profiles::parse("cl-ptc,cl-attestation", None, None, 32).unwrap(),
                genesis_root: format!("0x{:064x}", 1),
                genesis_time: 0,
                slot_duration: Duration::from_secs(12),
                client_revision: "test".into(),
                deployment_ref: "test-deployment".into(),
            });
            let rejected_id = format!("{}-{}", cfg.context_id, rejected.context_suffix());
            let accepted_id = format!("{}-{}", cfg.context_id, accepted.context_suffix());
            collector.context_replies.lock().unwrap().insert(
                rejected_id.clone(),
                CollectorReply::Partial(1, "profile unsupported"),
            );
            let recorder = Recorder::start(cfg).unwrap();
            wait_until(|| {
                let contexts = family(&recorder, "eth.cl.context");
                contexts.export_rejected == 1 && contexts.export_unconfirmed == 1
            })
            .await;
            for profile in [Profile::Ptc, Profile::Attestation] {
                assert!(recorder.emit_vote(
                    profile,
                    "eth.cl.object_received",
                    &recorder.point(),
                    json!({"test":true})
                ));
            }
            wait_until(|| {
                let receipts = family(&recorder, "eth.cl.object_received");
                receipts.dropped == 1 && receipts.export_unconfirmed == 1
            })
            .await;
            let records = collector_records(&collector);
            let receipts: Vec<_> = records
                .iter()
                .filter(|r| r["event_name"] == "eth.cl.object_received")
                .collect();
            assert_eq!(receipts.len(), 1);
            assert_eq!(receipts[0]["context_id"], accepted_id);

            collector
                .context_replies
                .lock()
                .unwrap()
                .remove(&rejected_id);
            for profile in [Profile::Ptc, Profile::Attestation] {
                assert!(recorder.emit_vote(
                    profile,
                    "eth.cl.object_received",
                    &recorder.point(),
                    json!({"test":true})
                ));
            }
            assert!(recorder.shutdown(Duration::from_secs(2)).await);
            let receipts = family(&recorder, "eth.cl.object_received");
            assert_eq!(receipts.generated, 4);
            assert_eq!(receipts.dropped, 1);
            assert_eq!(receipts.export_unconfirmed, 3);
            assert_eq!(family(&recorder, "eth.cl.context").export_unconfirmed, 2);
            let records = collector_records(&collector);
            let receipts: Vec<_> = records
                .iter()
                .filter(|r| r["event_name"] == "eth.cl.object_received")
                .collect();
            assert_eq!(
                receipts
                    .iter()
                    .filter(|r| r["context_id"] == rejected_id)
                    .count(),
                1
            );
            assert_eq!(
                receipts
                    .iter()
                    .filter(|r| r["context_id"] == accepted_id)
                    .count(),
                2
            );
            let repeated: Vec<_> = records
                .iter()
                .filter(|r| r["event_name"] == "eth.cl.context" && r["context_id"] == rejected_id)
                .collect();
            assert!(repeated.len() >= 2);
            assert!(repeated.windows(2).all(|pair| pair[0] == pair[1]));
            assert_eq!(
                records
                    .iter()
                    .filter(
                        |r| r["event_name"] == "eth.cl.context" && r["context_id"] == accepted_id
                    )
                    .count(),
                1
            );
        }
    }
}
