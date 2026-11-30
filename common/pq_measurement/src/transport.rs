//! SDK Logs provider/exporter with bounded per-family admission and delivery accounting.
use crate::{Config, EVENT_NAMES, Health, Protocol, Record};
use opentelemetry::{
    Context, InstrumentationScope, Key, KeyValue,
    logs::{AnyValue, LogRecord as _, Logger, LoggerProvider, Severity},
};
use opentelemetry_otlp::{WithExportConfig, WithHttpConfig, WithTonicConfig};
use opentelemetry_sdk::{
    Resource,
    error::OTelSdkResult,
    logs::{LogBatch, LogExporter as _, LogProcessor, SdkLogRecord, SdkLogger, SdkLoggerProvider},
};
use serde_json::Value;
use std::{
    cell::Cell,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tokio::sync::{Notify, mpsc};

pub(crate) type Entry = (SdkLogRecord, InstrumentationScope);

// The SDK rereads header environment at build time. Keep the validated snapshot authoritative,
// including percent decoding, and never forward incidental ambient credentials from tests or
// a later environment change. Serialization and response handling remain in the SDK exporter.
struct HttpClient {
    inner: reqwest::Client,
    headers: reqwest::header::HeaderMap,
}
impl std::fmt::Debug for HttpClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("TelemetryHttpClient")
    }
}
#[tonic::async_trait]
impl opentelemetry_http::HttpClient for HttpClient {
    async fn send_bytes(
        &self,
        mut request: tonic::codegen::http::Request<bytes::Bytes>,
    ) -> Result<tonic::codegen::http::Response<bytes::Bytes>, opentelemetry_http::HttpError> {
        let content_type = request
            .headers()
            .get(reqwest::header::CONTENT_TYPE)
            .cloned();
        *request.headers_mut() = self.headers.clone();
        if let Some(content_type) = content_type {
            request
                .headers_mut()
                .insert(reqwest::header::CONTENT_TYPE, content_type);
        }
        opentelemetry_http::HttpClient::send_bytes(&self.inner, request).await
    }
}
thread_local! { static ADMITTED: Cell<Option<bool>> = const { Cell::new(None) }; }
#[derive(Debug)]
struct Processor {
    sender: mpsc::Sender<Entry>,
    health: Arc<Health>,
}
impl LogProcessor for Processor {
    fn emit(&self, record: &mut SdkLogRecord, scope: &InstrumentationScope) {
        let Some(index) = record
            .event_name()
            .and_then(|name| EVENT_NAMES.iter().position(|n| *n == name))
        else {
            return;
        };
        let admitted = self
            .sender
            .try_send((record.clone(), scope.clone()))
            .is_ok();
        if !admitted {
            self.health.dropped(index, 1)
        }
        ADMITTED.with(|result| result.set(Some(admitted)));
    }
    fn force_flush(&self) -> OTelSdkResult {
        Ok(())
    }
    fn shutdown_with_timeout(&self, _timeout: Duration) -> OTelSdkResult {
        Ok(())
    }
}
pub(crate) fn provider(
    sender: mpsc::Sender<Entry>,
    health: Arc<Health>,
    resource: Resource,
) -> (SdkLoggerProvider, SdkLogger) {
    let provider = SdkLoggerProvider::builder()
        .with_resource(resource)
        .with_log_processor(Processor { sender, health })
        .build();
    let logger = provider.logger_with_scope(scope());
    (provider, logger)
}
fn scope() -> InstrumentationScope {
    InstrumentationScope::builder("lighthouse.eth.telemetry")
        .with_version(env!("CARGO_PKG_VERSION"))
        .build()
}
pub(crate) fn resource(config: &Config, process: &str) -> Resource {
    let mut values = config.settings.resources.clone();
    values.insert("eth.node.id".into(), config.node_id.clone());
    values.insert("service.name".into(), config.service_name.clone());
    values.insert("service.instance.id".into(), process.into());
    Resource::builder_empty()
        .with_attributes(
            values
                .into_iter()
                .map(|(key, value)| KeyValue::new(key, value)),
        )
        .build()
}
pub(crate) fn value(value: &Value) -> AnyValue {
    match value {
        Value::String(v) => AnyValue::String(v.clone().into()),
        Value::Bool(v) => AnyValue::Boolean(*v),
        Value::Number(v) => AnyValue::Int(v.as_i64().unwrap_or_default()),
        Value::Array(v) => AnyValue::ListAny(Box::new(v.iter().map(self::value).collect())),
        Value::Object(v) => AnyValue::Map(Box::new(
            v.iter()
                .map(|(k, v)| (Key::new(k.clone()), self::value(v)))
                .collect(),
        )),
        Value::Null => AnyValue::String("invalid-null".into()), // rejected before SDK admission
    }
}
pub(crate) fn error_type(record: &Record) -> Option<&str> {
    let data = &record.data;
    let outcome = match record.event_name.as_str() {
        "pq.aggregate_processed" => {
            let validation = data["validation_outcome"].as_str().unwrap_or("");
            if matches!(
                validation,
                "rejected" | "error" | "dropped" | "expired" | "cancelled"
            ) {
                Some(validation)
            } else if data["pool_outcome"] == "error" {
                Some("pool_error")
            } else {
                None
            }
        }
        "pq.aggregate_published" => data["outcome"].as_str().filter(|v| *v == "failed"),
        "pq.validation_batch" => data["outcome"]
            .as_str()
            .filter(|v| matches!(*v, "failed" | "cancelled")),
        "pq.operation_completed" => data["outcome"]
            .as_str()
            .filter(|v| matches!(*v, "failed" | "expired" | "cancelled" | "discarded_late")),
        "pq.duty_completed" => data["outcome"]
            .as_str()
            .filter(|v| matches!(*v, "failed" | "unavailable" | "missed_deadline")),
        _ => None,
    }?;
    Some(
        data["reason"]
            .as_str()
            .filter(|v| *v != "none")
            .unwrap_or(outcome),
    )
}
fn sdk_record(logger: &SdkLogger, record: &Record) -> SdkLogRecord {
    let mut log = logger.create_log_record();
    if let Some(name) = EVENT_NAMES.iter().find(|name| **name == record.event_name) {
        log.set_event_name(name)
    }
    log.set_timestamp(
        UNIX_EPOCH + Duration::from_nanos(record.timestamp_unix_ns.parse().unwrap_or_default()),
    );
    log.set_severity_number(Severity::Info);
    for (key, value) in [
        (
            "eth.telemetry.schema_version",
            record.schema_version.as_str(),
        ),
        ("eth.telemetry.context_id", record.context_id.as_str()),
        ("eth.telemetry.mode", record.mode.as_str()),
    ] {
        log.add_attribute(key, value.to_owned());
    }
    log.add_attribute(
        "eth.telemetry.event_seq",
        i64::try_from(record.event_seq).unwrap_or(i64::MAX),
    );
    if let Some(data) = record.data.as_object() {
        for (key, v) in data {
            log.add_attribute(format!("pq.{key}"), value(v));
        }
    }
    if let Some(error) = error_type(record) {
        log.add_attribute("error.type", error.to_owned());
    }
    log
}
pub(crate) fn emit(logger: &SdkLogger, record: &Record) -> bool {
    ADMITTED.with(|result| result.set(None));
    // Events are independent of trace sampling and ambient telemetry suppression; never attach
    // the current application's span or ordinary log bridge to this dedicated provider.
    let _context = Context::new().attach();
    logger.emit(sdk_record(logger, record));
    ADMITTED.with(|result| result.take().unwrap_or(false))
}
pub(crate) fn context(logger: &SdkLogger, record: &Record) -> Entry {
    let mut record = sdk_record(logger, record);
    record.set_observed_timestamp(SystemTime::now());
    (record, scope())
}
pub(crate) fn client(
    config: &Config,
    resource: Resource,
) -> Result<opentelemetry_otlp::LogExporter, String> {
    let settings = &config.settings;
    let mut exporter = match settings.protocol {
        Protocol::Grpc => {
            let mut channel = tonic::transport::Endpoint::from_shared(config.endpoint.clone())
                .map_err(|_| "invalid OTLP gRPC endpoint")?
                .connect_timeout(config.export_timeout)
                .timeout(config.export_timeout);
            if config.endpoint.starts_with("https://") {
                let mut tls = tonic::transport::ClientTlsConfig::new().with_native_roots();
                if let Some(cert) = &settings.certificate {
                    tls = tls.ca_certificate(tonic::transport::Certificate::from_pem(cert));
                }
                if let (Some(cert), Some(key)) =
                    (&settings.client_certificate, &settings.client_key)
                {
                    tls = tls.identity(tonic::transport::Identity::from_pem(cert, key));
                }
                channel = channel
                    .tls_config(tls)
                    .map_err(|_| "invalid OTLP gRPC TLS configuration")?;
            }
            let mut metadata = tonic::metadata::MetadataMap::new();
            for (key, value) in &settings.headers {
                metadata.insert(
                    tonic::metadata::MetadataKey::<tonic::metadata::Ascii>::from_bytes(
                        key.as_bytes(),
                    )
                    .map_err(|_| "invalid OTLP metadata name")?,
                    value.parse().map_err(|_| "invalid OTLP metadata value")?,
                );
            }
            // Tonic's interceptor API fixes its error type to the SDK's large Status.
            #[allow(clippy::result_large_err)]
            let mut builder = opentelemetry_otlp::LogExporter::builder()
                .with_tonic()
                .with_channel(channel.connect_lazy())
                .with_timeout(config.export_timeout)
                .with_interceptor(move |mut request: tonic::Request<()>| {
                    *request.metadata_mut() = metadata.clone();
                    Ok(request)
                });
            if settings.gzip {
                builder = builder.with_compression(opentelemetry_otlp::Compression::Gzip);
            }
            builder
                .build()
                .map_err(|_| "failed to configure OTLP gRPC Logs exporter")?
        }
        Protocol::HttpProtobuf => {
            let mut headers = reqwest::header::HeaderMap::new();
            for (key, value) in &settings.headers {
                headers.insert(
                    reqwest::header::HeaderName::from_bytes(key.as_bytes())
                        .map_err(|_| "invalid OTLP header name")?,
                    reqwest::header::HeaderValue::from_str(value)
                        .map_err(|_| "invalid OTLP header value")?,
                );
            }
            let mut client = reqwest::Client::builder()
                .timeout(config.export_timeout)
                .redirect(reqwest::redirect::Policy::none());
            if let Some(cert) = &settings.certificate {
                client = client.add_root_certificate(
                    reqwest::Certificate::from_pem(cert)
                        .map_err(|_| "invalid OTLP CA certificate")?,
                );
            }
            if let (Some(cert), Some(key)) = (&settings.client_certificate, &settings.client_key) {
                let mut pem = cert.clone();
                pem.push(b'\n');
                pem.extend(key);
                client = client.identity(
                    reqwest::Identity::from_pem(&pem)
                        .map_err(|_| "invalid OTLP client identity")?,
                );
            }
            opentelemetry_otlp::LogExporter::builder()
                .with_http()
                .with_protocol(opentelemetry_otlp::Protocol::HttpBinary)
                .with_endpoint(config.endpoint.clone())
                .with_timeout(config.export_timeout)
                .with_http_client(HttpClient {
                    inner: client
                        .build()
                        .map_err(|_| "failed to configure OTLP HTTP client")?,
                    headers,
                })
                .build()
                .map_err(|_| "failed to configure OTLP HTTP Logs exporter")?
        }
    };
    exporter.set_resource(&resource);
    Ok(exporter)
}
async fn export(
    exporter: &opentelemetry_otlp::LogExporter,
    config: &Config,
    records: &[&Entry],
) -> Result<(), ()> {
    let refs: Vec<_> = records.iter().map(|entry| (&entry.0, &entry.1)).collect();
    tokio::time::timeout(config.export_timeout, exporter.export(LogBatch::new(&refs)))
        .await
        .map_err(|_| ())?
        .map_err(|_| ())
}
// Context is immutable for this exporter. A successful submission is not proof of
// collector acceptance, but durable receiver lookup means healthy batches need no replay.
struct ContextExport {
    pending: bool,
    submitted: bool,
}

async fn flush(
    exporter: &opentelemetry_otlp::LogExporter,
    config: &Config,
    context: &Entry,
    batch: &mut Vec<Entry>,
    health: &Health,
    context_export: &mut ContextExport,
) {
    // Once submitted, idle ticks do no network work. Following an export failure,
    // replay context only when there is another data batch that needs it.
    if batch.is_empty() && context_export.submitted {
        return;
    }
    let mut available = true;
    if context_export.pending {
        match export(exporter, config, &[context]).await {
            Ok(()) => {
                context_export.pending = false;
                context_export.submitted = true;
            }
            Err(()) => {
                health.export_error();
                available = false;
            }
        }
    }
    let mut groups: [Vec<Entry>; 10] = std::array::from_fn(|_| Vec::new());
    for record in batch.drain(..) {
        if let Some(index) = record
            .0
            .event_name()
            .and_then(|name| EVENT_NAMES.iter().position(|n| *n == name))
            && let Some(group) = groups.get_mut(index)
        {
            group.push(record)
        }
    }
    for (index, group) in groups
        .iter()
        .enumerate()
        .filter(|(_, group)| !group.is_empty())
    {
        if !available {
            health.dropped(index, group.len() as u64);
            continue;
        }
        match export(exporter, config, &group.iter().collect::<Vec<_>>()).await {
            Ok(()) => health.unconfirmed(index, group.len() as u64),
            Err(()) => {
                health.export_error();
                health.dropped(index, group.len() as u64);
                available = false;
                context_export.pending = true;
            }
        }
    }
}
#[allow(clippy::too_many_arguments)]
pub(crate) async fn run(
    exporter: opentelemetry_otlp::LogExporter,
    config: Config,
    mut receiver: mpsc::Receiver<Entry>,
    context: Entry,
    health: Arc<Health>,
    stop: Arc<Notify>,
    finished: Arc<Notify>,
    done: Arc<AtomicBool>,
) {
    let mut batch = Vec::with_capacity(config.batch_size);
    let mut context_export = ContextExport {
        pending: true,
        submitted: false,
    };
    let mut interval = tokio::time::interval(config.flush_interval);
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        tokio::select! {
            _=stop.notified()=>{receiver.close();break},
            record=receiver.recv()=>match record {Some(record)=>{batch.push(record);if batch.len()>=config.batch_size {flush(&exporter,&config,&context,&mut batch,&health,&mut context_export).await}},None=>break},
            _=interval.tick()=>{flush(&exporter,&config,&context,&mut batch,&health,&mut context_export).await;}
        }
    }
    while let Some(record) = receiver.recv().await {
        batch.push(record);
        if batch.len() >= config.batch_size {
            flush(
                &exporter,
                &config,
                &context,
                &mut batch,
                &health,
                &mut context_export,
            )
            .await;
        }
    }
    // Even immediate shutdown before the first tick must attempt the initial context.
    if !batch.is_empty() || !context_export.submitted {
        flush(
            &exporter,
            &config,
            &context,
            &mut batch,
            &health,
            &mut context_export,
        )
        .await;
    }
    if context_export.submitted {
        health.unconfirmed(0, 1)
    } else {
        health.dropped(0, 1)
    }
    let _ = exporter.shutdown_with_timeout(config.export_timeout);
    done.store(true, Ordering::Release);
    finished.notify_waiters();
}

#[cfg(test)]
pub(crate) fn request(
    records: &[&Record],
) -> opentelemetry_proto::tonic::collector::logs::v1::ExportLogsServiceRequest {
    // Test mapping uses the SDK's own protobuf transformer, never an alternate wire encoder.
    let Some(first) = records.first() else {
        return Default::default();
    };
    let resource = Resource::builder_empty()
        .with_attributes([
            KeyValue::new("eth.node.id", first.node_id.clone()),
            KeyValue::new("service.name", first.service_name.clone()),
            KeyValue::new("service.instance.id", first.process_id.clone()),
        ])
        .build();
    let provider = SdkLoggerProvider::builder()
        .with_resource(resource.clone())
        .build();
    let logger = provider.logger("lighthouse.eth.telemetry");
    let entries: Vec<_> = records
        .iter()
        .map(|record| context(&logger, record))
        .collect();
    let refs: Vec<_> = entries.iter().map(|entry| (&entry.0, &entry.1)).collect();
    opentelemetry_proto::tonic::collector::logs::v1::ExportLogsServiceRequest {
        resource_logs:
            opentelemetry_proto::transform::logs::tonic::group_logs_by_resource_and_scope(
                LogBatch::new(&refs),
                &(&resource).into(),
            ),
    }
}
