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

/// The specification's published examples, pinned at spec commit fbd01887.
fn examples() -> Vec<Record> {
    [
        include_str!("../tests/fixtures/cl.examples.json"),
        include_str!("../tests/fixtures/cl-readiness.examples.json"),
        include_str!("../tests/fixtures/bandwidth.examples.json"),
    ]
    .into_iter()
    .flat_map(|fixture| serde_json::from_str::<Vec<Record>>(fixture).unwrap())
    .collect()
}
#[test]
fn orbit_and_single_vote_examples_round_trip() {
    let orbit: std::collections::BTreeMap<String, Record> =
        serde_json::from_str(include_str!("../tests/fixtures/orbit.examples.json")).unwrap();
    let votes: Vec<Record> = serde_json::from_str(include_str!(
        "../tests/fixtures/cl-attestation.examples.json"
    ))
    .unwrap();
    for record in orbit.values().chain(votes.iter()) {
        assert_eq!(record.schema_version, SCHEMA_VERSION);
        assert!(EVENT_NAMES.contains(&record.event_name.as_str()));
        assert!(valid_body(&record.data, 65536));
        assert_eq!(
            reconstruct(&transport::request(&[record])),
            vec![serde_json::to_value(record).unwrap()]
        );
    }
}

pub(crate) fn cl_context() -> Value {
    crate::cl::context(
        &format!("0x{:064x}", 1),
        0,
        Duration::from_secs(12),
        "test-commit",
        "test-node",
        true,
        false,
        "test-libp2p",
    )
}
/// A CL-only recorder configuration; tests opt in to the bandwidth profile explicitly.
pub(crate) fn config(endpoint: &str) -> Config {
    let mut c = Config::new(endpoint, "test-node", "test-context").unwrap();
    c.cl_context_data = Some(cl_context());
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
            let data:serde_json::Map<String,Value>=record.attributes.iter().filter_map(|attribute|attribute.key.strip_prefix(&format!("{}.", family_prefix(&record.event_name))).map(|name|(name.to_owned(),json_value(attribute.value.as_ref().unwrap())))).collect();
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
    assert!(cl_global().is_none());
    let iterations = 1_000_000_u32;
    let start = Instant::now();
    for _ in 0..iterations {
        black_box(cl_global());
    }
    let disabled_ns = start.elapsed().as_nanos() as f64 / f64::from(iterations);
    let mut cfg = config("http://127.0.0.1:1");
    cfg.queue_capacity = 16_384;
    let recorder = Recorder::start(cfg).unwrap();
    let start = Instant::now();
    for _ in 0..16_384 {
        let received = recorder.point();
        black_box(recorder.emit("eth.cl.object_received",&received,Mode::Production,json!({
            "message":{"topic":"/eth2/01234567/beacon_block/ssz_snappy","gossip_id":"0x0123456789012345678901234567890123456789"},
            "receipt":recorder.reference(),"received":received
        })));
    }
    let admitted_ns = start.elapsed().as_nanos() as f64 / 16_384_f64;
    assert_eq!(family(&recorder, "eth.cl.object_received").dropped, 0);
    let start = Instant::now();
    for _ in 0..16_384 {
        let received = recorder.point();
        black_box(recorder.emit("eth.cl.object_received",&received,Mode::Production,json!({
            "message":{"topic":"/eth2/01234567/beacon_block/ssz_snappy","gossip_id":"0x0123456789012345678901234567890123456789"},
            "receipt":recorder.reference(),"received":received
        })));
    }
    let dropped_ns = start.elapsed().as_nanos() as f64 / 16_384_f64;
    assert_eq!(family(&recorder, "eth.cl.object_received").dropped, 16_384);
    eprintln!(
        "Hook-path microbenchmark: disabled global lookup {disabled_ns:.1} ns; enabled point+JSON+ID+successful queue {admitted_ns:.1} ns; same path with full-queue drop {dropped_ns:.1} ns. Current-thread worker did not run: excludes serialization, network and full-node contention."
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
            "eth.cl.object_received",
            &recorder.point(),
            Mode::Production,
            json!({"test":"bounded"}),
        );
    }
    // The current-thread runtime has not yielded, so exactly two records can be queued.
    assert_eq!(recorder.snapshot().queue_depth, 2);
    assert_eq!(
        family(&recorder, "eth.cl.object_received").generated,
        10_000
    );
    assert_eq!(family(&recorder, "eth.cl.object_received").dropped, 9_998);
    assert!(start.elapsed() < Duration::from_secs(2));
    assert!(recorder.shutdown(Duration::from_secs(2)).await);
    assert_eq!(family(&recorder, "eth.cl.object_received").dropped, 10_000);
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
        "eth.cl.object_received",
        &a.point(),
        Mode::Production,
        json!({"null":null})
    ));
    assert_eq!(a.next_seq.load(Ordering::Relaxed), before + 1);
    assert!(!a.emit(
        "eth.cl.object_received",
        &a.point(),
        Mode::Production,
        json!({"overflow":u64::MAX})
    ));
    assert!(!a.emit(
        "eth.cl.object_received",
        &a.point(),
        Mode::Production,
        json!({"float":1.5})
    ));
    assert!(!a.emit(
        "eth.cl.object_received",
        &b.point(),
        Mode::Production,
        json!({})
    ));
    assert_eq!(family(&a, "eth.cl.object_received").dropped, 4);
    a.record_summary_eviction("eth.cl.object_received");
    assert_eq!(family(&a, "eth.cl.object_received").summary_evictions, 1);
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
        let event = request
            .resource_logs
            .iter()
            .flat_map(|r| &r.scope_logs)
            .flat_map(|s| &s.log_records)
            .next()
            .map_or("", |r| r.event_name.as_str());
        let reply = if self.stall.load(Ordering::Relaxed) {
            CollectorReply::Stall
        } else if self.fail.load(Ordering::Relaxed) {
            CollectorReply::Unavailable
        } else {
            self.replies
                .lock()
                .unwrap()
                .get(event)
                .copied()
                .unwrap_or_default()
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
            .find(|record| record.event_name == "eth.cl.object_received")
            .unwrap();
        assert!(recorder.emit(
            "eth.cl.object_received",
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
            .any(|record| record["event_name"] == "eth.cl.object_received")
    );
    assert!(records.iter().all(|record| matches!(
        record["event_name"].as_str(),
        Some("eth.cl.context" | "eth.cl.object_received")
    )));
    assert_eq!(
        family(&recorder, "eth.cl.object_received").export_unconfirmed,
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
        "eth.cl.object_received",
        &recorder.point(),
        Mode::Production,
        json!({"test":true})
    ));
    let start = Instant::now();
    assert!(!recorder.shutdown(Duration::from_millis(1)).await);
    assert!(start.elapsed() < Duration::from_millis(200));
    assert!(recorder.shutdown(Duration::from_secs(2)).await);
    assert!(recorder.snapshot().export_errors > 0);
    assert_eq!(family(&recorder, "eth.cl.object_received").dropped, 1);
    assert_eq!(
        family(&recorder, "eth.cl.object_received").export_unconfirmed,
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
            "authorization=Bearer%20test%2Ctoken,x-test-header=a+b%3Dc",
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
    let mut cfg = Config::from_settings(settings, "http-context").unwrap();
    cfg.cl_context_data = Some(cl_context());
    cfg.export_timeout = Duration::from_secs(1);
    let recorder = Recorder::start(cfg).unwrap();
    let example = examples()
        .into_iter()
        .find(|record| record.event_name == "eth.cl.object_received")
        .unwrap();
    assert!(recorder.emit(
        "eth.cl.object_received",
        &recorder.point(),
        example.mode,
        example.data
    ));
    assert!(recorder.shutdown(Duration::from_secs(3)).await);
    assert_eq!(recorder.snapshot().export_errors, 0);
    assert_eq!(
        family(&recorder, "eth.cl.object_received").export_unconfirmed,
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
            assert!(headers.contains("x-test-header: a+b=c\r\n"));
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
            "eth.cl.object_received",
            &recorder.point(),
            Mode::Production,
            json!({"receipt":true})
        ));
    }
    wait_until(|| family(&recorder, "eth.cl.object_received").export_unconfirmed == 10).await;
    let requests = collector.requests.lock().unwrap().len();
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(collector.requests.lock().unwrap().len(), requests);
    assert!(recorder.shutdown(Duration::from_secs(2)).await);
    assert_eq!(collector.requests.lock().unwrap().len(), requests);
    let records = collector_records(&collector);
    assert_eq!(records.first().unwrap()["event_name"], "eth.cl.context");
    assert_eq!(
        records
            .iter()
            .filter(|r| r["event_name"] == "eth.cl.context")
            .count(),
        1
    );
    assert_eq!(records.len(), 11);
    let context = family(&recorder, "eth.cl.context");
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
            "eth.cl.object_received",
            &recorder.point(),
            Mode::Production,
            json!({"receipt":true})
        ))
    };
    emit();
    wait_until(|| family(&recorder, "eth.cl.object_received").export_unconfirmed == 1).await;
    collector.set_reply("eth.cl.object_received", CollectorReply::Unavailable);
    emit();
    wait_until(|| family(&recorder, "eth.cl.object_received").dropped == 1).await;
    let requests = collector.requests.lock().unwrap().len();
    tokio::time::sleep(Duration::from_millis(100)).await;
    // Context already reached the collector once; an outage alone needs no idle replay.
    assert_eq!(collector.requests.lock().unwrap().len(), requests);
    collector.set_reply("eth.cl.object_received", CollectorReply::Full);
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
            "eth.cl.context",
            "eth.cl.object_received",
            "eth.cl.object_received",
            "eth.cl.context",
            "eth.cl.object_received"
        ]
    );
    assert_eq!(records[0], records[3]); // Retry preserves the original immutable identity.
    let receipts = family(&recorder, "eth.cl.object_received");
    assert_eq!(receipts.generated, 3);
    assert_eq!(receipts.dropped, 1);
    assert_eq!(receipts.export_unconfirmed, 2);
    assert_eq!(family(&recorder, "eth.cl.context").generated, 1);
    assert_eq!(family(&recorder, "eth.cl.context").export_unconfirmed, 1);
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
    assert_eq!(records[0]["event_name"], "eth.cl.context");
    assert_eq!(family(&recorder, "eth.cl.context").export_unconfirmed, 1);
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
    let data = json!({"message":{"topic":"/eth2/test/beacon_block/ssz_snappy","gossip_id":"0x0123"},"receipt":attempt,"received":received});
    assert!(recorder.emit(
        "eth.cl.object_received",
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
        .filter(|r| r["event_name"] == "eth.cl.context")
        .collect();
    assert!(contexts.len() >= 2);
    assert!(contexts.windows(2).all(|p| p[0] == p[1]));
    assert_eq!(family(&recorder, "eth.cl.context").generated, 1);
    let receipt = records
        .iter()
        .find(|r| r["event_name"] == "eth.cl.object_received")
        .unwrap();
    assert_eq!(receipt["data"], data);
    assert_eq!(receipt["timestamp_unix_ns"], json!(received.unix_ns));
    assert_eq!(receipt["process_id"], json!(recorder.process_id()));
    assert_eq!(family(&recorder, "eth.cl.object_received").dropped, 0);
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
    collector.set_reply("eth.cl.object_received", reply);
    let recorder = Recorder::start(config).unwrap();
    wait_until(|| family(&recorder, "eth.cl.context").export_unconfirmed == 1).await;
    for _ in 0..3 {
        emit_sample(&recorder, "eth.cl.object_received");
    }
    emit_sample(&recorder, "eth.cl.object_processed");
    assert!(recorder.shutdown(Duration::from_secs(2)).await);
    let observed = family(&recorder, "eth.cl.object_received");
    assert_eq!(observed.generated, 3);
    assert_eq!(observed.export_rejected, expected.rejected);
    assert_eq!(observed.dropped, expected.discarded);
    assert_eq!(observed.export_unconfirmed, 3 - expected.discarded);
    assert_eq!(recorder.snapshot().export_errors, expected.failures);
    assert_eq!(recorder.snapshot().export_warnings, expected.warnings);

    let processed = family(&recorder, "eth.cl.object_processed");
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
        assert_eq!(record["event_name"], "eth.cl.object_received");
        assert_eq!(record["event_seq"], offset + 1);
        assert_eq!(record["process_id"], recorder.process_id());
    }
    if !expected.skip_following {
        let processed = reconstruct(&requests[2]);
        assert_eq!(processed[0]["event_name"], "eth.cl.object_processed");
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
        collector.set_reply(
            "eth.cl.context",
            CollectorReply::Partial(1, "rejected context"),
        );
        let recorder = Recorder::start(config).unwrap();
        wait_until(|| family(&recorder, "eth.cl.context").export_rejected == 1).await;
        tokio::time::sleep(idle).await;
        assert_eq!(collector.requests.lock().unwrap().len(), 1);
        assert_eq!(family(&recorder, "eth.cl.context").export_unconfirmed, 0);

        emit_sample(&recorder, "eth.cl.object_received");
        wait_until(|| family(&recorder, "eth.cl.object_received").dropped == 1).await;
        assert_eq!(collector.requests.lock().unwrap().len(), 2);
        assert_eq!(family(&recorder, "eth.cl.context").export_rejected, 2);
        assert_eq!(family(&recorder, "eth.cl.context").dropped, 0);

        collector.set_reply(
            "eth.cl.context",
            CollectorReply::Partial(0, "context warning"),
        );
        emit_sample(&recorder, "eth.cl.object_received");
        wait_until(|| family(&recorder, "eth.cl.object_received").export_unconfirmed == 1).await;
        assert_eq!(family(&recorder, "eth.cl.context").export_unconfirmed, 1);
        assert_eq!(recorder.snapshot().export_warnings, 1);
        assert_eq!(recorder.snapshot().export_errors, 0);

        collector.set_reply("eth.cl.object_received", CollectorReply::Unavailable);
        emit_sample(&recorder, "eth.cl.object_received");
        wait_until(|| family(&recorder, "eth.cl.object_received").dropped == 2).await;
        collector.set_reply("eth.cl.object_received", CollectorReply::Full);
        collector.set_reply(
            "eth.cl.context",
            CollectorReply::Partial(1, "rejected replay"),
        );
        emit_sample(&recorder, "eth.cl.object_received");
        assert!(recorder.shutdown(Duration::from_secs(2)).await);

        let context = family(&recorder, "eth.cl.context");
        assert_eq!(context.generated, 1);
        assert_eq!(context.export_rejected, 3);
        assert_eq!(context.dropped, 0);
        assert_eq!(context.export_unconfirmed, 1);
        assert_eq!(recorder.snapshot().export_errors, 1);

        let receipts = family(&recorder, "eth.cl.object_received");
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
        collector.set_reply(
            "eth.cl.context",
            CollectorReply::Partial(1, "rejected context"),
        );
        let recorder = Recorder::start(config).unwrap();
        wait_until(|| family(&recorder, "eth.cl.context").export_rejected == 1).await;
        emit_sample(&recorder, "eth.cl.object_received");
        wait_until(|| family(&recorder, "eth.cl.context").export_rejected == 2).await;
        assert!(recorder.shutdown(Duration::from_secs(2)).await);

        assert_eq!(collector.requests.lock().unwrap().len(), 2);
        let context = family(&recorder, "eth.cl.context");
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
            .find(|series| series.get_label()[0].get_value() == "eth.cl.object_stage")
            .unwrap();
        assert_eq!(unused_family.get_counter().get_value(), 0.0, "{name}");
    }
    for name in [
        "pq_measurement_export_errors_total",
        "pq_measurement_export_warnings_total",
    ] {
        assert!(metrics.iter().any(|metric| metric.get_name() == name));
    }
    let unused_family = family(&recorder, "eth.cl.object_stage");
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
    // Nothing may be lost to the exporter queue in this accounting test.
    c.queue_capacity = 8192;
    c.orbit_context_data = Some(orbit::context(
        &format!("0x{:064x}", 1),
        0,
        Duration::from_secs(12),
        "test-commit",
        "test-node",
        orbit::Context {
            fork_digest: "0x00000001".into(),
            total_limit: 1024,
            orbit_limit: 128,
            slashing_limit: 128,
            signature_bytes: 2264,
            validator: false,
            izar_scheduled: true,
        },
    ));
    c.orbit_context_data.as_mut().unwrap()["hooks"]["duty"] = json!({
        "status":"available", "description":"The loopback fixture drives known proposer outcomes directly."
    });
    let recorder = Recorder::start(c).unwrap();
    // Disabled: every hook is a no-op that returns no guard and touches no registry.
    assert!(cl_global().is_none() && bandwidth_global().is_none() && installed().is_none());
    assert!(crate::cl::received(crate::cl::Kind::Block, "/eth2/x", "0x00").is_none());
    assert!(crate::cl::submit("0x00").is_none());
    assert!(
        crate::cl::publication(
            crate::cl::Kind::Block,
            crate::cl::block_object(1, 1),
            crate::cl::PublicationSource::Api
        )
        .is_none()
    );
    let mut stage = crate::cl::Stage::new(crate::cl::Kind::Block, "import", || {
        panic!("object metadata must not be built while the profile is disabled")
    });
    stage.finish("success", "none");
    drop(stage);
    crate::cl::shutdown();
    assert_eq!(family(&recorder, "eth.cl.object_stage").generated, 0);

    install_global(recorder)
        .map_err(|_| "already initialized")
        .unwrap();
    let recorder = cl_global().unwrap().clone();
    // The CL-only recorder leaves the bandwidth profile disabled.
    assert!(bandwidth_global().is_none());
    crate::cl::test_support::exercise_lifecycle();
    crate::cl::test_support::exercise_stages().await;
    crate::cl::test_support::exercise_queued_admission();
    crate::cl::test_support::exercise_registry_regressions();
    orbit::test_support::emit();
    assert!(recorder.shutdown(Duration::from_secs(5)).await);
    let snapshot = recorder.snapshot();
    assert_eq!(snapshot.export_errors, 0);
    let records = collector_records(&collector);
    for (name, counts) in &snapshot.families {
        // Exactly the records whose queue admission failed in the forced-full-queue case.
        let expected_drops = u64::from(*name == "eth.cl.object_processed");
        assert_eq!(counts.dropped, expected_drops, "{name}");
        assert_eq!(
            records.iter().filter(|r| r["event_name"] == *name).count() as u64,
            counts.generated - counts.dropped,
            "{name}"
        );
        assert!(!name.starts_with("eth.cl.traffic") || counts.generated == 0);
    }
    for record in &records {
        assert_eq!(record["schema_version"], "eth.telemetry/0.6");
        assert_eq!(record["mode"], "production");
    }
    let cl_records: Vec<_> = records
        .iter()
        .filter(|record| {
            record["event_name"]
                .as_str()
                .is_some_and(|name| family_prefix(name) == "eth.cl")
        })
        .cloned()
        .collect();
    crate::cl::test_support::check_lifecycle(&cl_records);
    crate::cl::test_support::check_stages(&cl_records);
    crate::cl::test_support::check_queued_admission(&cl_records);
    crate::cl::test_support::check_registry_regressions(&cl_records);
    // Opt-in capture permits external validation of the actual exporter output against the
    // pinned schemas and reference functions (see tests/validate_capture.py).
    if let Ok(path) = std::env::var("ETH_TELEMETRY_CL_CAPTURE") {
        std::fs::write(path, serde_json::to_vec_pretty(&cl_records).unwrap()).unwrap();
    }
    orbit::test_support::check(&records);
    if let Ok(directory) = std::env::var("ETH_TELEMETRY_ORBIT_CAPTURE_DIR") {
        use prost::Message;
        let directory = std::path::Path::new(&directory);
        std::fs::create_dir_all(directory).unwrap();
        std::fs::write(
            directory.join("records.json"),
            serde_json::to_vec_pretty(&records).unwrap(),
        )
        .unwrap();
        for (index, request) in collector.requests.lock().unwrap().iter().enumerate() {
            std::fs::write(
                directory.join(format!("{index:03}.protobuf")),
                request.encode_to_vec(),
            )
            .unwrap();
        }
    }
    let _ = stop.send(());
}

#[tokio::test]
#[ignore = "manual actual SDK export to an operator-selected Weaver listener"]
async fn export_sdk_events_to_weaver() {
    let endpoint =
        std::env::var("ETH_TELEMETRY_WEAVER_ENDPOINT").expect("set the isolated listener endpoint");
    let mut cfg = config(&endpoint);
    let traffic = examples()
        .into_iter()
        .find(|example| example.event_name == "eth.cl.traffic_context")
        .unwrap();
    cfg.bandwidth_context_data = Some(traffic.data);
    let recorder = Recorder::start(cfg).unwrap();
    for example in examples() {
        if example.event_name == "eth.cl.context" {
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

/// The production context body fits the bounded record budget and the wire mapping.
#[test]
fn production_contexts_fit_bounded_export_limits() {
    for envelope_scheduled in [false, true] {
        let context = crate::cl::context(
            &format!("0x{:064x}", 1),
            1_606_824_023,
            Duration::from_secs(12),
            "0123456789abcdef0123456789abcdef01234567",
            "deployment:mainnet-observer-1",
            true,
            envelope_scheduled,
            "9eb8691cd760418305baab4d87c8f4e23573222f+gossipsub-payload-observer",
        );
        assert!(valid_body(&context, CONTEXT_BUDGET));
        for key in [
            "client_revision",
            "instrumentation_revision",
            "protocol",
            "protocol_variant",
            "gossip_id_rule",
            "deployment_ref",
        ] {
            let text = context[key].as_str().unwrap();
            assert!(!text.is_empty() && text.len() <= 256, "{key}");
        }
    }
}

#[tokio::test]
async fn cl_only_export_does_not_generate_or_admit_bandwidth_records() {
    let (endpoint, collector, stop) = collector().await;
    let recorder = Recorder::start(config(&endpoint)).unwrap();
    assert!(recorder.meter_provider.is_none());
    assert!(!recorder.emit(
        "eth.cl.traffic_context",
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
    assert_eq!(records[0]["event_name"], "eth.cl.context");
    assert_eq!(records[0]["context_id"], "test-context-cl");
    assert_eq!(records[0]["event_seq"], 0);
    assert_eq!(records[1]["event_seq"], 1);
    assert_eq!(family(&recorder, "eth.cl.traffic_context").generated, 0);
    let _ = stop.send(());
}

#[tokio::test]
async fn bandwidth_only_export_does_not_generate_or_admit_cl_records() {
    let (endpoint, collector, stop) = collector().await;
    let mut cfg = config(&endpoint);
    cfg.cl_context_data = None;
    cfg.bandwidth_context_data = Some(json!({}));
    let recorder = Recorder::start(cfg).unwrap();
    assert!(recorder.meter_provider.is_some());
    for name in [
        "eth.cl.object_received",
        "eth.cl.object_processed",
        "eth.cl.object_publication",
        "eth.cl.object_stage",
    ] {
        assert!(!recorder.emit(
            name,
            &recorder.point(),
            Mode::Production,
            json!({"test":true})
        ));
        assert_eq!(family(&recorder, name).generated, 0);
    }
    assert!(recorder.emit(
        "eth.cl.traffic_context",
        &recorder.point(),
        Mode::Production,
        json!({"test":true})
    ));
    assert!(recorder.shutdown(Duration::from_secs(2)).await);
    let records = collector_records(&collector);
    assert_eq!(records.len(), 1);
    assert_eq!(records[0]["event_name"], "eth.cl.traffic_context");
    assert_eq!(records[0]["context_id"], "test-context-traffic");
    assert_eq!(family(&recorder, "eth.cl.context").generated, 0);
    let _ = stop.send(());
}

#[tokio::test]
async fn bandwidth_context_rejection_is_isolated_from_cl() {
    let (endpoint, sink, stop) = collector().await;
    let mut cfg = config(&endpoint);
    cfg.bandwidth_context_data = Some(json!({}));
    sink.set_reply(
        "eth.cl.traffic_context",
        CollectorReply::Partial(1, "test rejection"),
    );
    let recorder = Recorder::start(cfg).unwrap();
    for name in ["eth.cl.traffic_context", "eth.cl.object_received"] {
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
    assert_eq!(family(&recorder, "eth.cl.object_received").dropped, 0);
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
async fn cl_context_rejection_replays_same_context_identity_without_touching_bandwidth() {
    for protocol in [Protocol::Grpc, Protocol::HttpProtobuf] {
        let (mut cfg, collector, _stop) = otlp_collector(protocol).await;
        cfg.bandwidth_context_data = Some(json!({}));
        collector.set_reply(
            "eth.cl.context",
            CollectorReply::Partial(1, "CL unsupported"),
        );
        let recorder = Recorder::start(cfg).unwrap();
        wait_until(|| family(&recorder, "eth.cl.context").export_rejected == 1).await;
        emit_sample(&recorder, "eth.cl.traffic_context");
        emit_sample(&recorder, "eth.cl.object_received");
        wait_until(|| family(&recorder, "eth.cl.object_received").dropped == 1).await;
        wait_until(|| family(&recorder, "eth.cl.traffic_context").export_unconfirmed == 1).await;
        assert_eq!(family(&recorder, "eth.cl.traffic_context").dropped, 0);
        collector.set_reply("eth.cl.context", CollectorReply::Full);
        emit_sample(&recorder, "eth.cl.object_received");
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
